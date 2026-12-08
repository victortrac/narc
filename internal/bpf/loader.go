package bpf

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const (
	// DecisionAllow permits file access.
	DecisionAllow uint8 = 1
	// DecisionDeny blocks file access.
	DecisionDeny uint8 = 2
	// DecisionAllowNoTaint permits sensitive file access without tainting the process.
	DecisionAllowNoTaint uint8 = 3
	// MaxHostnamePortPolicies is the maximum number of ports stored per hostname template.
	MaxHostnamePortPolicies = 8
)

// HostPortDecision represents a hostname rule materialized across one or more ports.
type HostPortDecision struct {
	Port     uint16
	Decision uint8
}

// Loader manages the lifecycle of BPF programs and maps.
type Loader struct {
	objs             auditObjects
	lsmLink          link.Link
	networkLSMLink   link.Link
	sendmsgLSMLink   link.Link
	dnsLookupLink    link.Link
	dnsLookupRetLink link.Link
	execLink         link.Link
	forkLink         link.Link
	exitLink         link.Link
	sysEnterLink     link.Link
	sysExitLink      link.Link
}

// CheckBPFLSM verifies that the BPF LSM is enabled in the kernel.
func CheckBPFLSM() error {
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return fmt.Errorf("reading LSM list: %w", err)
	}
	modules := splitComma(strings.TrimSpace(string(data)))
	for _, m := range modules {
		if m == "bpf" {
			return nil
		}
	}
	return fmt.Errorf("BPF LSM not enabled; active LSMs: %s", strings.TrimSpace(string(data)))
}

// Load loads the BPF programs and maps into the kernel and attaches them.
func Load() (*Loader, error) {
	if err := CheckBPFLSM(); err != nil {
		return nil, err
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("removing memlock rlimit: %w", err)
	}

	l := &Loader{}

	spec, err := loadAudit()
	if err != nil {
		return nil, fmt.Errorf("loading BPF spec: %w", err)
	}
	populateKprobeKernelVersions(spec, currentKernelVersionCode())
	if err := spec.LoadAndAssign(&l.objs, nil); err != nil {
		return nil, fmt.Errorf("loading BPF objects: %w", err)
	}
	if err := l.SetDaemonPID(uint32(os.Getpid())); err != nil {
		l.Close()
		return nil, fmt.Errorf("setting daemon PID: %w", err)
	}

	l.lsmLink, err = link.AttachLSM(link.LSMOptions{
		Program: l.objs.AuditFileOpen,
	})
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("attaching LSM hook: %w", err)
	}

	l.networkLSMLink, err = link.AttachLSM(link.LSMOptions{
		Program: l.objs.AuditSocketConnect,
	})
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("attaching network LSM hook: %w", err)
	}

	l.sendmsgLSMLink, err = link.AttachLSM(link.LSMOptions{
		Program: l.objs.AuditSocketSendmsg,
	})
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("attaching sendmsg LSM hook: %w", err)
	}

	l.execLink, err = link.AttachTracing(link.TracingOptions{
		Program: l.objs.AuditProcessExec,
	})
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("attaching exec tracepoint: %w", err)
	}

	l.forkLink, err = link.AttachTracing(link.TracingOptions{
		Program: l.objs.AuditProcessFork,
	})
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("attaching fork tracepoint: %w", err)
	}

	l.exitLink, err = link.AttachTracing(link.TracingOptions{
		Program: l.objs.AuditProcessExit,
	})
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("attaching exit tracepoint: %w", err)
	}

	l.sysEnterLink, err = link.AttachTracing(link.TracingOptions{
		Program: l.objs.AuditSysEnter,
	})
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("attaching sys_enter tracepoint: %w", err)
	}

	l.sysExitLink, err = link.AttachTracing(link.TracingOptions{
		Program: l.objs.AuditSysExit,
	})
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("attaching sys_exit tracepoint: %w", err)
	}

	if err := l.attachDNSLookupUprobe(); err != nil {
		// Best-effort: hostname observation should not block daemon startup.
		log.Printf("warning: attaching DNS lookup uprobes failed: %v", err)
		l.dnsLookupLink = nil
		l.dnsLookupRetLink = nil
	}

	return l, nil
}

func inodeKey(dev uint32, inode uint64) auditInodeKey {
	return auditInodeKey{
		Dev:   dev,
		Inode: inode,
	}
}

func policyKey(tgid uint32, dev uint32, inode uint64) auditPolicyKey {
	return auditPolicyKey{
		Tgid:  tgid,
		Dev:   dev,
		Inode: inode,
	}
}

func executableFilePolicyKey(exeDev uint32, exeInode uint64, fileDev uint32, fileInode uint64) auditExecutableFilePolicyKey {
	return auditExecutableFilePolicyKey{
		ExeDev:    exeDev,
		FileDev:   fileDev,
		ExeInode:  exeInode,
		FileInode: fileInode,
	}
}

func tgidFromPIDTgid(pidTgid uint64) uint32 {
	tgid := uint32(pidTgid >> 32)
	if tgid == 0 {
		tgid = uint32(pidTgid)
	}
	return tgid
}

func networkPolicyKey(tgid uint32, family uint16, ip string, port uint16) (auditNetworkPolicyKey, error) {
	addr, err := parseNetworkAddr(ip)
	if err != nil {
		return auditNetworkPolicyKey{}, err
	}

	key := auditNetworkPolicyKey{
		Tgid:   tgid,
		Family: family,
		Port:   port,
	}
	copyNetworkAddr(key.Addr[:], addr)
	return key, nil
}

func executableNetworkPolicyKey(dev uint32, inode uint64, family uint16, ip string, port uint16) (auditExecutableNetworkPolicyKey, error) {
	addr, err := parseNetworkAddr(ip)
	if err != nil {
		return auditExecutableNetworkPolicyKey{}, err
	}

	key := auditExecutableNetworkPolicyKey{
		Dev:    dev,
		Inode:  inode,
		Family: family,
		Port:   port,
	}
	copyNetworkAddr(key.Addr[:], addr)
	return key, nil
}

func networkWatchKey(family uint16, ip string, port uint16) (auditNetworkWatchKey, error) {
	addr, err := parseNetworkAddr(ip)
	if err != nil {
		return auditNetworkWatchKey{}, err
	}

	key := auditNetworkWatchKey{
		Family: family,
		Port:   port,
	}
	copyNetworkAddr(key.Addr[:], addr)
	return key, nil
}

func hostnameWatchKey(host string, port uint16) (auditHostnameWatchKey, error) {
	host = normalizeHostname(host)
	if host == "" {
		return auditHostnameWatchKey{}, fmt.Errorf("empty hostname")
	}

	key := auditHostnameWatchKey{
		Port:     port,
		HostHash: hashHostname(host),
	}
	return key, nil
}

func hostnameWatchPortsKey(host string) (auditHostnameWatchPortsKey, error) {
	host = normalizeHostname(host)
	if host == "" {
		return auditHostnameWatchPortsKey{}, fmt.Errorf("empty hostname")
	}
	return auditHostnameWatchPortsKey{HostHash: hashHostname(host)}, nil
}

func executableHostnamePolicyKey(dev uint32, inode uint64, host string, port uint16) (auditExecutableHostnamePolicyKey, error) {
	host = normalizeHostname(host)
	if host == "" {
		return auditExecutableHostnamePolicyKey{}, fmt.Errorf("empty hostname")
	}

	key := auditExecutableHostnamePolicyKey{
		Dev:      dev,
		Inode:    inode,
		Port:     port,
		HostHash: hashHostname(host),
	}
	return key, nil
}

func executableHostnamePortPoliciesKey(dev uint32, inode uint64, host string) (auditExecutableHostnamePortPoliciesKey, error) {
	host = normalizeHostname(host)
	if host == "" {
		return auditExecutableHostnamePortPoliciesKey{}, fmt.Errorf("empty hostname")
	}

	key := auditExecutableHostnamePortPoliciesKey{
		Dev:      dev,
		Inode:    inode,
		HostHash: hashHostname(host),
	}
	return key, nil
}

func parseNetworkAddr(ip string) (netip.Addr, error) {
	if strings.TrimSpace(ip) == "" {
		return netip.Addr{}, nil
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse ip %q: %w", ip, err)
	}
	return addr.Unmap(), nil
}

func normalizeHostname(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	return host
}

func hashHostname(host string) uint64 {
	const (
		offset uint64 = 1469598103934665603
		prime  uint64 = 1099511628211
	)

	hash := offset
	for i := 0; i < len(host); i++ {
		hash ^= uint64(host[i])
		hash *= prime
	}
	return hash
}

func copyNetworkAddr(dst []byte, addr netip.Addr) {
	if !addr.IsValid() {
		clear(dst)
		return
	}
	if addr.Is4() {
		copy(dst, addr.AsSlice())
	} else {
		addr16 := addr.As16()
		copy(dst, addr16[:])
	}
}

// SetEnforcementPaused updates the kernel runtime_config map to pause or resume enforcement.
func (l *Loader) SetEnforcementPaused(paused bool) error {
	var val uint8
	if paused {
		val = 1
	}
	return l.objs.RuntimeConfig.Update(uint32(0), val, ebpf.UpdateAny)
}

// SetDaemonPID records the daemon's own TGID in the kernel daemon_pid map so
// BPF hooks never audit, taint, or block the daemon itself.
func (l *Loader) SetDaemonPID(tgid uint32) error {
	return l.objs.DaemonPid.Update(uint32(0), tgid, ebpf.UpdateAny)
}

// AddSensitiveInode marks a file as sensitive in the BPF map.
func (l *Loader) AddSensitiveInode(dev uint32, inode uint64) error {
	return l.objs.SensitiveInodes.Update(inodeKey(dev, inode), uint8(1), ebpf.UpdateAny)
}

// HasSensitiveInode reports whether a sensitive inode entry exists in the BPF map.
func (l *Loader) HasSensitiveInode(dev uint32, inode uint64) (bool, error) {
	key := inodeKey(dev, inode)
	var value uint8
	if err := l.objs.SensitiveInodes.Lookup(key, &value); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// RemoveSensitiveInode removes a file from the sensitive inodes BPF map.
func (l *Loader) RemoveSensitiveInode(dev uint32, inode uint64) error {
	return l.objs.SensitiveInodes.Delete(inodeKey(dev, inode))
}

// SetFilePolicy sets an access policy for a process tgid and file.
func (l *Loader) SetFilePolicy(tgid uint32, dev uint32, inode uint64, decision uint8) error {
	return l.objs.FilePolicy.Update(policyKey(tgid, dev, inode), decision, ebpf.UpdateAny)
}

// DeleteFilePolicy removes an access policy for a process tgid and file.
func (l *Loader) DeleteFilePolicy(tgid uint32, dev uint32, inode uint64) error {
	return l.objs.FilePolicy.Delete(policyKey(tgid, dev, inode))
}

// SetPolicy sets an access policy for a specific process and file.
func (l *Loader) SetPolicy(pidTgid uint64, dev uint32, inode uint64, decision uint8) error {
	return l.SetFilePolicy(tgidFromPIDTgid(pidTgid), dev, inode, decision)
}

// DeletePolicy removes an access policy for a specific process and file.
func (l *Loader) DeletePolicy(pidTgid uint64, dev uint32, inode uint64) error {
	return l.DeleteFilePolicy(tgidFromPIDTgid(pidTgid), dev, inode)
}

// SetExecutableFilePolicy sets a file access policy keyed by executable and file identity.
func (l *Loader) SetExecutableFilePolicy(exeDev uint32, exeInode uint64, fileDev uint32, fileInode uint64, decision uint8) error {
	return l.objs.ExecutableFilePolicy.Update(executableFilePolicyKey(exeDev, exeInode, fileDev, fileInode), decision, ebpf.UpdateAny)
}

// DeleteExecutableFilePolicy removes a file access policy keyed by executable and file identity.
func (l *Loader) DeleteExecutableFilePolicy(exeDev uint32, exeInode uint64, fileDev uint32, fileInode uint64) error {
	return l.objs.ExecutableFilePolicy.Delete(executableFilePolicyKey(exeDev, exeInode, fileDev, fileInode))
}

// AddTaintedProcess marks a process as tainted in the BPF map.
func (l *Loader) AddTaintedProcess(tgid uint32) error {
	return l.objs.TaintedPids.Update(tgid, uint8(1), ebpf.UpdateAny)
}

// RemoveTaintedProcess removes a tainted-process marker from the BPF map.
func (l *Loader) RemoveTaintedProcess(tgid uint32) error {
	return l.objs.TaintedPids.Delete(tgid)
}

// SetNetworkPolicy sets an outbound network policy for a specific process.
func (l *Loader) SetNetworkPolicy(tgid uint32, family uint16, ip string, port uint16, decision uint8) error {
	key, err := networkPolicyKey(tgid, family, ip, port)
	if err != nil {
		return err
	}
	return l.objs.NetworkPolicy.Update(key, decision, ebpf.UpdateAny)
}

// SetExecutableNetworkPolicy stores a connect-time network policy keyed by executable identity.
func (l *Loader) SetExecutableNetworkPolicy(dev uint32, inode uint64, family uint16, ip string, port uint16, decision uint8) error {
	key, err := executableNetworkPolicyKey(dev, inode, family, ip, port)
	if err != nil {
		return err
	}
	return l.objs.ExecutableNetworkPolicy.Update(key, decision, ebpf.UpdateAny)
}

// DeleteExecutableNetworkPolicy removes a connect-time network policy keyed by executable identity.
func (l *Loader) DeleteExecutableNetworkPolicy(dev uint32, inode uint64, family uint16, ip string, port uint16) error {
	key, err := executableNetworkPolicyKey(dev, inode, family, ip, port)
	if err != nil {
		return err
	}
	return l.objs.ExecutableNetworkPolicy.Delete(key)
}

// SetNetworkWatch marks a destination for audit-only logging across all processes.
func (l *Loader) SetNetworkWatch(family uint16, ip string, port uint16) error {
	key, err := networkWatchKey(family, ip, port)
	if err != nil {
		return err
	}
	return l.objs.NetworkWatchlist.Update(key, uint8(1), ebpf.UpdateAny)
}

// DeleteNetworkWatch removes a global audit-only network watch entry.
func (l *Loader) DeleteNetworkWatch(family uint16, ip string, port uint16) error {
	key, err := networkWatchKey(family, ip, port)
	if err != nil {
		return err
	}
	return l.objs.NetworkWatchlist.Delete(key)
}

// SetHostnameWatch marks an exact hostname:port as watched for in-kernel DNS expansion.
func (l *Loader) SetHostnameWatch(host string, port uint16) error {
	key, err := hostnameWatchKey(host, port)
	if err != nil {
		return err
	}
	return l.objs.HostnameWatchlist.Update(key, uint8(1), ebpf.UpdateAny)
}

// DeleteHostnameWatch removes an exact hostname:port watch template.
func (l *Loader) DeleteHostnameWatch(host string, port uint16) error {
	key, err := hostnameWatchKey(host, port)
	if err != nil {
		return err
	}
	return l.objs.HostnameWatchlist.Delete(key)
}

// SetHostnameWatchPorts stores the watched port list for a hostname so service-less DNS lookups can materialize concrete watches.
func (l *Loader) SetHostnameWatchPorts(host string, ports []uint16) error {
	if len(ports) > MaxHostnamePortPolicies {
		return fmt.Errorf("too many hostname watch ports for %s: %d > %d", host, len(ports), MaxHostnamePortPolicies)
	}
	key, err := hostnameWatchPortsKey(host)
	if err != nil {
		return err
	}
	value := auditHostnameWatchPortsValue{
		Count: uint32(len(ports)),
	}
	copy(value.Ports[:], ports)
	return l.objs.HostnameWatchPorts.Update(key, value, ebpf.UpdateAny)
}

// DeleteHostnameWatchPorts removes the watched port list for a hostname.
func (l *Loader) DeleteHostnameWatchPorts(host string) error {
	key, err := hostnameWatchPortsKey(host)
	if err != nil {
		return err
	}
	return l.objs.HostnameWatchPorts.Delete(key)
}

// SetExecutableHostnamePolicy stores a kernel-side hostname policy template keyed by executable identity.
func (l *Loader) SetExecutableHostnamePolicy(dev uint32, inode uint64, host string, port uint16, decision uint8) error {
	key, err := executableHostnamePolicyKey(dev, inode, host, port)
	if err != nil {
		return err
	}
	return l.objs.ExecutableHostnamePolicy.Update(key, decision, ebpf.UpdateAny)
}

// DeleteExecutableHostnamePolicy removes a kernel-side hostname policy template.
func (l *Loader) DeleteExecutableHostnamePolicy(dev uint32, inode uint64, host string, port uint16) error {
	key, err := executableHostnamePolicyKey(dev, inode, host, port)
	if err != nil {
		return err
	}
	return l.objs.ExecutableHostnamePolicy.Delete(key)
}

// SetExecutableHostnamePortPolicies stores the hostname port list for service-less DNS lookups keyed by executable identity.
func (l *Loader) SetExecutableHostnamePortPolicies(dev uint32, inode uint64, host string, entries []HostPortDecision) error {
	if len(entries) > MaxHostnamePortPolicies {
		return fmt.Errorf("too many hostname port policies for %s: %d > %d", host, len(entries), MaxHostnamePortPolicies)
	}
	key, err := executableHostnamePortPoliciesKey(dev, inode, host)
	if err != nil {
		return err
	}
	value := auditExecutableHostnamePortPoliciesValue{
		Count: uint32(len(entries)),
	}
	for i, entry := range entries {
		value.Entries[i].Port = entry.Port
		value.Entries[i].Decision = entry.Decision
	}
	return l.objs.ExecutableHostnamePortPolicies.Update(key, value, ebpf.UpdateAny)
}

// DeleteExecutableHostnamePortPolicies removes the hostname port list for service-less DNS lookups.
func (l *Loader) DeleteExecutableHostnamePortPolicies(dev uint32, inode uint64, host string) error {
	key, err := executableHostnamePortPoliciesKey(dev, inode, host)
	if err != nil {
		return err
	}
	return l.objs.ExecutableHostnamePortPolicies.Delete(key)
}

// EventReader returns a ringbuf reader for file access audit events.
func (l *Loader) EventReader() (*ringbuf.Reader, error) {
	return ringbuf.NewReader(l.objs.Events)
}

// CreateEventReader returns a ringbuf reader for tainted file-creation events.
func (l *Loader) CreateEventReader() (*ringbuf.Reader, error) {
	return ringbuf.NewReader(l.objs.CreateEvents)
}

// NetworkEventReader returns a ringbuf reader for outbound network audit events.
func (l *Loader) NetworkEventReader() (*ringbuf.Reader, error) {
	return ringbuf.NewReader(l.objs.NetworkEvents)
}

// DNSLookupEventReader returns a ringbuf reader for observed hostname lookup events.
func (l *Loader) DNSLookupEventReader() (*ringbuf.Reader, error) {
	return ringbuf.NewReader(l.objs.DnsLookupEvents)
}

// ExecEventReader returns a ringbuf reader for process exec events.
func (l *Loader) ExecEventReader() (*ringbuf.Reader, error) {
	return ringbuf.NewReader(l.objs.ExecEvents)
}

// ForkEventReader returns a ringbuf reader for tainted process fork events.
func (l *Loader) ForkEventReader() (*ringbuf.Reader, error) {
	return ringbuf.NewReader(l.objs.ForkEvents)
}

// ExitEventReader returns a ringbuf reader for process exit events.
func (l *Loader) ExitEventReader() (*ringbuf.Reader, error) {
	return ringbuf.NewReader(l.objs.ExitEvents)
}

// DeleteFilePoliciesForTGID removes all file policy entries for a given tgid.
func (l *Loader) DeleteFilePoliciesForTGID(tgid uint32) error {
	var key auditPolicyKey
	var val uint8
	var toDelete []auditPolicyKey

	iter := l.objs.FilePolicy.Iterate()
	for iter.Next(&key, &val) {
		if key.Tgid == tgid {
			toDelete = append(toDelete, key)
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterating file_policy map: %w", err)
	}

	for _, k := range toDelete {
		if err := l.objs.FilePolicy.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("deleting policy key: %w", err)
		}
	}
	return nil
}

// DeletePoliciesForPID removes all policy entries for a given pid_tgid.
func (l *Loader) DeletePoliciesForPID(pidTgid uint64) error {
	return l.DeleteFilePoliciesForTGID(tgidFromPIDTgid(pidTgid))
}

// DeleteNetworkPoliciesForPID removes all network policy entries for a given tgid.
func (l *Loader) DeleteNetworkPoliciesForPID(tgid uint32) error {
	var key auditNetworkPolicyKey
	var val uint8
	var toDelete []auditNetworkPolicyKey

	iter := l.objs.NetworkPolicy.Iterate()
	for iter.Next(&key, &val) {
		if key.Tgid == tgid {
			toDelete = append(toDelete, key)
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterating network_policy map: %w", err)
	}

	for _, k := range toDelete {
		if err := l.objs.NetworkPolicy.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("deleting network policy key: %w", err)
		}
	}
	return nil
}

// Close detaches all BPF programs and closes all resources.
func (l *Loader) Close() error {
	var firstErr error
	links := []link.Link{
		l.dnsLookupLink,
		l.dnsLookupRetLink,
		l.sysExitLink,
		l.sysEnterLink,
		l.exitLink,
		l.forkLink,
		l.execLink,
		l.sendmsgLSMLink,
		l.networkLSMLink,
		l.lsmLink,
	}
	for _, lnk := range links {
		if lnk != nil {
			if err := lnk.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if err := l.objs.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func (l *Loader) attachDNSLookupUprobe() error {
	path, err := findLibcSharedObject()
	if err != nil {
		return err
	}
	exe, err := link.OpenExecutable(path)
	if err != nil {
		return err
	}
	lnk, err := exe.Uprobe("getaddrinfo", l.objs.AuditGetaddrinfo, nil)
	if err != nil {
		return err
	}
	retLink, err := exe.Uretprobe("getaddrinfo", l.objs.AuditGetaddrinfoRet, nil)
	if err != nil {
		lnk.Close()
		return err
	}
	l.dnsLookupLink = lnk
	l.dnsLookupRetLink = retLink
	return nil
}

func findLibcSharedObject() (string, error) {
	candidates := []string{
		"/lib/x86_64-linux-gnu/libc.so.6",
		"/usr/lib/x86_64-linux-gnu/libc.so.6",
		"/lib/aarch64-linux-gnu/libc.so.6",
		"/usr/lib/aarch64-linux-gnu/libc.so.6",
		"/lib/ld-musl-x86_64.so.1",
		"/lib/ld-musl-aarch64.so.1",
		"/lib64/libc.so.6",
		"/usr/lib64/libc.so.6",
		"/lib/libc.so.6",
		"/usr/lib/libc.so.6",
		"/usr/lib/libc.so",
	}
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err != nil {
			continue
		}
		if info.Mode()&0111 == 0 {
			continue
		}
		return candidate, nil
	}
	return "", fmt.Errorf("libc shared object not found")
}

const magicKernelVersion uint32 = 0xFFFFFFFE

// currentKernelVersionCode computes the Linux KERNEL_VERSION(major, minor, patch)
// code via uname(2) instead of cilium/ebpf's default vDSO /proc/self/mem probe,
// which fails with EACCES when the process is non-dumpable (PR_SET_DUMPABLE=0).
func currentKernelVersionCode() uint32 {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		if kv, ok := parseKernelReleaseVersionCode(unix.ByteSliceToString(uts.Release[:])); ok {
			return kv
		}
	}
	// BPF LSM requires Linux >= 5.7 and Linux >= 5.0 ignores attr.kern_version;
	// returning a non-zero fallback prevents cilium/ebpf from opening /proc/self/mem.
	return (5 << 16) | (7 << 8)
}

func parseKernelReleaseVersionCode(release string) (uint32, bool) {
	var parts [3]uint32
	idx := 0
	i := 0
	for idx < 3 && i < len(release) {
		start := i
		var v uint32
		for i < len(release) && release[i] >= '0' && release[i] <= '9' {
			if v > 65535 {
				return 0, false
			}
			v = v*10 + uint32(release[i]-'0')
			i++
		}
		if i == start {
			break
		}
		parts[idx] = v
		idx++
		if i < len(release) && release[i] == '.' {
			i++
			continue
		}
		break
	}
	if idx < 2 || parts[0] > 65535 {
		return 0, false
	}
	major, minor, patch := parts[0], parts[1], parts[2]
	if minor > 255 {
		minor = 255
	}
	if patch > 255 {
		patch = 255
	}
	code := (major << 16) | (minor << 8) | patch
	if code == 0 || code == magicKernelVersion {
		return 0, false
	}
	return code, true
}

func populateKprobeKernelVersions(spec *ebpf.CollectionSpec, kv uint32) {
	if spec == nil || kv == 0 || kv == magicKernelVersion {
		return
	}
	for _, prog := range spec.Programs {
		if prog.Type == ebpf.Kprobe && (prog.KernelVersion == 0 || prog.KernelVersion == magicKernelVersion) {
			prog.KernelVersion = kv
		}
	}
}

// splitComma splits a comma-separated string into trimmed parts.
func splitComma(s string) []string {
	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}
