"""Apply pinned Windows route/lifecycle and receipt-bound recovery changes.

Normal routing prefixes, gateways, metrics and policy are unchanged. Recovery
can only clear the exact fixed-GUID/LUID orphan validated by the SYSTEM parent;
it never adopts an existing adapter by name or uninstalls a driver. The modified
dependency source is included in corresponding-source.zip.
"""
import hashlib
from pathlib import Path
import sys

TARGET = Path(__file__).resolve().parents[1] / 'core/vendor/github.com/sagernet/sing-tun/tun_windows.go'
PREIMAGE = '6b0afb3a803508975dd9c97bc1d07c3e67f9bfcaba85f3227f3154a6d2e7fb2e'
INTERFACE_TARGET = TARGET.with_name('tun_interface_windows.go')
INTERFACE_PREIMAGE = '8f0f43c11f1a396e63bd4636c8112c92cdaf02fb67f30eba18486f893ded8e73'
WINTUN_TARGET = TARGET.parent / 'internal/wintun/wintun_windows.go'
WINTUN_PREIMAGE = 'b20c036332f305d8a6e207becd05b9763a8868e78682101922e388111cceb985'
WINTUN_WITNESS = r'''// ObserveOracleAdapterCreate enables one fixed timing witness on the
// bundled Wintun. No native diagnostic text leaves the callback.
func ObserveOracleAdapterCreate() {
	// Wintun passes a DWORD64 timestamp in one argument slot on Windows x64.
	if unsafe.Sizeof(uintptr(0)) != 8 || procWintunSetLogger.Find() != nil {
		return
	}
	syscall.SyscallN(procWintunSetLogger.Addr(), windows.NewCallback(oracleAdapterCreateLogger))
}

func oracleAdapterCreateLogger(level uint32, _ uint64, message *uint16) uintptr {
	const wintunLogInfo = 0
	if level == wintunLogInfo && message != nil && windows.UTF16PtrToString(message) == "Creating adapter" {
		_, _ = os.Stderr.WriteString("ADAPTER_PNP_BEGIN\n")
	}
	return 0
}

'''
CACHE = '''// Oracle Proxy keeps only its own unconfigured, sessionless adapter between
// explicit Off and On. This avoids repeated Windows PnP removal/creation.
var oracleAdapterMutex sync.Mutex
var oraclePreparedAdapter *wintun.Adapter
var oracleStrictlyParked bool
var oracleRestoreBindings func(uint64) error

func openOracleAdapter(name string) (*wintun.Adapter, error) {
	if name == "OracleProxy" {
		oracleAdapterMutex.Lock()
		// Only a fresh validated RESUME generation can convert a parked
		// creator into an activatable adapter. A direct open cannot do so.
		if oracleStrictlyParked || oracleRestoreBindings != nil {
			oracleAdapterMutex.Unlock()
			return nil, fmt.Errorf("PARK_BINDINGS_RESTORE_FAILED")
		}
		prepared := oraclePreparedAdapter
		oraclePreparedAdapter = nil
		oracleAdapterMutex.Unlock()
		if prepared != nil { return prepared, nil }
	}
	// A cold caller must never adopt an unrelated same-name adapter.
	return wintun.CreateAdapter(name, TunnelType, generateGUIDByDeviceName(name))
}

func ResumeOracleAdapterBindings() error {
	oracleAdapterMutex.Lock()
	defer oracleAdapterMutex.Unlock()
	if !oracleStrictlyParked || oraclePreparedAdapter == nil { return fmt.Errorf("PARK_CREATOR_MISSING") }
	luid := winipcfg.LUID(oraclePreparedAdapter.LUID())
	if err := verifyOracleParkedEmpty(luid); err != nil { return err }
	if oracleRestoreBindings != nil {
		if err := oracleRestoreBindings(uint64(luid)); err != nil { return err }
	}
	if err := verifyOracleRecoveryIdentity(luid); err != nil { return err }
	oracleRestoreBindings = nil
	oracleStrictlyParked = false
	return nil
}

func ClosePreparedOracleAdapter() {
	oracleAdapterMutex.Lock()
	defer oracleAdapterMutex.Unlock()
	if oraclePreparedAdapter != nil {
		if oracleRestoreBindings != nil {
			if err := oracleRestoreBindings(oraclePreparedAdapter.LUID()); err != nil {
				fmt.Fprintln(os.Stderr, "PARK_AUDIT_FAILED PARK_BINDINGS_RESTORE_FAILED")
			}
		}
		oracleRestoreBindings = nil
		oraclePreparedAdapter.Close()
		oraclePreparedAdapter = nil
		oracleStrictlyParked = false
	}
}

// Create only this process's private, sessionless adapter before READY. No
// addresses, routes, DNS or packet session may be retained in standby. Do not
// adopt a preexisting adapter: the authenticated parent verifies removal first.
func PrepareOracleAdapter() error {
	oracleAdapterMutex.Lock()
	prepared := oraclePreparedAdapter != nil
	oracleAdapterMutex.Unlock()
	if prepared { return nil }
	fmt.Fprintln(os.Stderr, "ADAPTER_CREATE_BEGIN")
	started := time.Now()
	wintun.ObserveOracleAdapterCreate()
	adapter, err := wintun.CreateAdapter("OracleProxy", TunnelType, generateGUIDByDeviceName("OracleProxy"))
	fmt.Fprintln(os.Stderr, "ADAPTER_CREATE_MS", time.Since(started).Milliseconds())
	if err != nil { return err }
	owned := &NativeTun{adapter: adapter, options: Options{Name: "OracleProxy"}}
	if err = owned.prepareOracleAdapter(); err != nil {
		adapter.Close()
		return err
	}
	return nil
}

// Called only after fresh CreateAdapter, or this process's own session End.
// The read-only empty audit never grants ownership and never opens by name.
func oraclePreparedDNSAbsent(luid winipcfg.LUID) bool {
	return oraclePreparedDNSProblem(luid) == ""
}

func oraclePreparedDNSProblem(luid winipcfg.LUID) string {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeAllInterfaces)
	if err != nil { return "PARK_INTERFACE_QUERY_FAILED" }
	matches := 0
	reason := ""
	for _, entry := range adapters {
		if entry == nil { return "PARK_INTERFACE_QUERY_FAILED" }
		if entry.LUID != luid { continue }
		matches++
		reason = oracleAdapterDNSProblem(entry)
	}
	if matches != 1 { return "PARK_INTERFACE_QUERY_FAILED" }
	return reason
}

func oracleAdapterDNSProblem(entry *winipcfg.IPAdapterAddresses) string {
	if entry.FirstDNSServerAddress != nil { return "PARK_DNS_SERVER_PRESENT" }
	if entry.DNSSuffix() != "" { return "PARK_DNS_SUFFIX_PRESENT" }
	// GAA can return allocated list nodes whose UTF-16 suffix is empty.
	// Inspect every value, fail closed on an unexpectedly long or cyclic list.
	visited := 0
	for suffix := entry.FirstDNSSuffix; suffix != nil; suffix = suffix.Next {
		if visited >= 256 { return "PARK_DNS_LIST_INVALID" }
		if suffix.String() != "" { return "PARK_DNS_SUFFIX_PRESENT" }
		visited++
	}
	return ""
}

func (t *NativeTun) prepareOracleAdapter() error {
	luid := winipcfg.LUID(t.adapter.LUID())
	started := time.Now()
	// Reuse the already audited native empty-state boundary. Only a verified
	// inactive local-only adapter with NO DNS metadata avoids redundant writes.
	// Any query error, ambiguity, manual address/route, or DNS metadata takes
	// exactly the existing full cleanup path, with the same failure handling.
	empty := verifyOracleDormantEmpty(luid) == nil && oraclePreparedDNSAbsent(luid)
	if !empty {
		// Scope is closed while the parent's persistent fail-close guard is still
		// active. Remove addresses, routes and DNS before acknowledging standby.
		if err := luid.FlushIPAddresses(windows.AF_UNSPEC); err != nil {
			fmt.Fprintln(os.Stderr, "TUN_CLEANUP_IP_FAILED")
			return err
		}
		if err := luid.FlushRoutes(windows.AF_UNSPEC); err != nil {
			fmt.Fprintln(os.Stderr, "TUN_CLEANUP_ROUTE_FAILED")
			return err
		}
		if err := luid.FlushDNS(windows.AF_INET); err != nil {
			fmt.Fprintln(os.Stderr, "TUN_CLEANUP_DNS4_FAILED")
			return err
		}
		if err := luid.FlushDNS(windows.AF_INET6); err != nil {
			fmt.Fprintln(os.Stderr, "TUN_CLEANUP_DNS6_FAILED")
			return err
		}
	}
	fmt.Fprintln(os.Stderr, "ADAPTER_AUDIT_MS", time.Since(started).Milliseconds())
	if empty { fmt.Fprintln(os.Stderr, "ADAPTER_EMPTY_AUDITED") }

	oracleAdapterMutex.Lock()
	defer oracleAdapterMutex.Unlock()
	if oraclePreparedAdapter != nil {
		return os.ErrExist
	}
	oraclePreparedAdapter = t.adapter
	return nil
}

'''
PARKED = '''// ParkOracleAdapter may be called only after the owner has ended its TUN
// session and closed the whole proxy instance. No supplied interface ID is
// accepted. An existing same-name adapter can never acquire this authority.
func ParkOracleAdapter(park, restore func(uint64) error) (err error) {
	oracleAdapterMutex.Lock()
	defer oracleAdapterMutex.Unlock()
	defer func() { oracleStrictlyParked = err == nil }()
	if park == nil || restore == nil || oracleRestoreBindings != nil { return fmt.Errorf("PARK_BINDINGS_LOAD_FAILED") }
	if oraclePreparedAdapter == nil { return fmt.Errorf("PARK_CREATOR_MISSING") }
	luid := winipcfg.LUID(oraclePreparedAdapter.LUID())
	if err := verifyOracleDormantEmpty(luid); err != nil { return err }
	// The orphan audit allows only OS-created local rows on this exact Down
	// interface. PARKED requires none. Flush while the parent still holds WFP.
	// FlushIPAddresses may report success after an individual Delete failed;
	// the separate full-table readback below always decides.
	var clearErr error
	if err = verifyOracleParkedEmpty(luid); err != nil {
		oracleLogParkedCounts(luid, "before")
		if !oracleParkedConfigPresent(err) { return err }
		dns := oraclePreparedDNSProblem(luid)
		switch dns {
		case "":
		case "PARK_DNS_SERVER_PRESENT", "PARK_DNS_SUFFIX_PRESENT":
			// Clear only our held creator's fixed GUID. Never change a default DNS
			// setting or touch another interface. Some drivers reject this write
			// while disconnected, so require independent readback after admin Down.
			clearErr = clearOracleParkedDNS(luid)
			if clearErr != nil && clearErr.Error() != "PARK_DNS4_CLEAR_FAILED" && clearErr.Error() != "PARK_DNS6_CLEAR_FAILED" { return clearErr }
		default:
			return fmt.Errorf("%s", dns)
		}
		if err := verifyOracleRecoveryIdentity(luid); err != nil { return err }
		if err := luid.FlushIPAddresses(windows.AF_UNSPEC); err != nil { return fmt.Errorf("PARK_IP_QUERY_FAILED") }
		if err := verifyOracleRecoveryIdentity(luid); err != nil { return err }
		_ = luid.FlushRoutes(windows.AF_UNSPEC)
		err = verifyOracleParkedEmpty(luid)
		if err != nil {
			oracleLogParkedCounts(luid, "flushed")
			if !oracleParkedConfigPresent(err) { return err }
		}
	}
	// Even with no assigned IP/route, Windows can retain stack-owned multicast
	// memberships and fallback DNS servers. Unbind only the creator's two IP
	// protocol paths. Native code journals the previous graph before mutation.
	// Arm the same-LUID restore BEFORE attempting either path or its readback.
	if err := verifyOracleRecoveryIdentity(luid); err != nil { return err }
	oracleRestoreBindings = restore
	if err := park(uint64(luid)); err != nil { return err }
	err = verifyOracleParkedEmpty(luid)
	if err != nil {
		oracleLogParkedCounts(luid, "down")
		if clearErr != nil && (err.Error() == "PARK_DNS_SERVER_PRESENT" || err.Error() == "PARK_DNS_SUFFIX_PRESENT") { return clearErr }
	}
	return err
}

// Report only the counts of an exact creator's native metadata. These failure
// diagnostics never grant permission to retain or activate an interface.
func oracleLogParkedCounts(luid winipcfg.LUID, stage string) {
	if err := verifyOracleRecoveryIdentity(luid); err != nil { return }
	counts := [7]int{-1, -1, -1, -1, -1, -1, -1}
	if rows, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC); err == nil {
		counts[0] = 0
		for _, row := range rows { if row.InterfaceLUID == luid { counts[0]++ } }
	}
	if rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC); err == nil {
		counts[4] = 0
		for _, row := range rows { if row.InterfaceLUID == luid { counts[4]++ } }
	}
	rows, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeAllInterfaces)
	if err == nil {
		var owned *winipcfg.IPAdapterAddresses
		for _, row := range rows {
			if row == nil { owned = nil; break }
			if row.LUID != luid { continue }
			if owned != nil { owned = nil; break }
			owned = row
		}
		if owned != nil {
			counts[1] = oracleParkedListCount(owned.FirstUnicastAddress, func(p *windows.IpAdapterUnicastAddress) *windows.IpAdapterUnicastAddress { return p.Next })
			counts[2] = oracleParkedListCount(owned.FirstAnycastAddress, func(p *windows.IpAdapterAnycastAddress) *windows.IpAdapterAnycastAddress { return p.Next })
			counts[3] = oracleParkedListCount(owned.FirstMulticastAddress, func(p *windows.IpAdapterMulticastAddress) *windows.IpAdapterMulticastAddress { return p.Next })
			counts[5] = oracleParkedListCount(owned.FirstDNSServerAddress, func(p *windows.IpAdapterDnsServerAdapter) *windows.IpAdapterDnsServerAdapter { return p.Next })
			counts[6] = 0
			if owned.DNSSuffix() != "" { counts[6]++ }
			visited := 0
			for suffix := owned.FirstDNSSuffix; suffix != nil; suffix = suffix.Next {
				if visited >= 256 { counts[6] = -1; break }
				if suffix.String() != "" { counts[6]++ }
				visited++
			}
		}
	}
	for i := range counts { if counts[i] > 65535 { counts[i] = -1 } }
	if err := verifyOracleRecoveryIdentity(luid); err != nil { return }
	fmt.Fprintln(os.Stderr, "PARK_COUNTS", stage, counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6])
}

func oracleParkedListCount[T any](p *T, next func(*T) *T) int {
	count := 0
	for ; p != nil; p = next(p) {
		if count >= 256 { return -1 }
		count++
	}
	return count
}

func oracleParkedConfigPresent(err error) bool {
	switch err.Error() {
	case "PARK_IP_NOT_EMPTY", "PARK_ROUTE_NOT_EMPTY", "PARK_DNS_SERVER_PRESENT", "PARK_DNS_SUFFIX_PRESENT":
		return true
	}
	return false
}

func clearOracleParkedDNS(luid winipcfg.LUID) error {
	empty, err := windows.UTF16PtrFromString("")
	if err != nil { return fmt.Errorf("PARK_DNS4_CLEAR_FAILED") }
	var firstError error
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		if err := verifyOracleRecoveryIdentity(luid); err != nil { return err }
		settings := &winipcfg.DnsInterfaceSettings{
			Version: winipcfg.DnsInterfaceSettingsVersion1,
			Flags: winipcfg.DnsInterfaceSettingsFlagNameserver | winipcfg.DnsInterfaceSettingsFlagSearchList | winipcfg.DnsInterfaceSettingsFlagDomain,
			NameServer: empty, SearchList: empty, Domain: empty,
		}
		reason := "PARK_DNS4_CLEAR_FAILED"
		if family == windows.AF_INET6 {
			settings.Flags |= winipcfg.DnsInterfaceSettingsFlagIPv6
			reason = "PARK_DNS6_CLEAR_FAILED"
		}
		if err := winipcfg.SetInterfaceDnsSettings(*generateGUIDByDeviceName("OracleProxy"), settings); err != nil && firstError == nil {
			firstError = fmt.Errorf("%s", reason)
		}
	}
	return firstError
}

func VerifyParkedOracleAdapter() error {
	oracleAdapterMutex.Lock()
	defer oracleAdapterMutex.Unlock()
	if !oracleStrictlyParked || oraclePreparedAdapter == nil { return fmt.Errorf("PARK_CREATOR_MISSING") }
	return verifyOracleParkedEmpty(winipcfg.LUID(oraclePreparedAdapter.LUID()))
}

func verifyOracleParkedEmpty(luid winipcfg.LUID) error {
	if err := verifyOracleRecoveryIdentity(luid); err != nil { return err }
	addresses, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil { return fmt.Errorf("PARK_IP_QUERY_FAILED") }
	for _, address := range addresses {
		if address.InterfaceLUID == luid { return fmt.Errorf("PARK_IP_NOT_EMPTY") }
	}
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil { return fmt.Errorf("PARK_ROUTE_QUERY_FAILED") }
	for _, route := range routes {
		if route.InterfaceLUID == luid { return fmt.Errorf("PARK_ROUTE_NOT_EMPTY") }
	}
	// Match the native Off-state audit, including adapters without an active IP binding.
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeAllInterfaces)
	if err != nil { return fmt.Errorf("PARK_INTERFACE_QUERY_FAILED") }
	matches := 0
	for _, entry := range adapters {
		if entry == nil { return fmt.Errorf("PARK_INTERFACE_QUERY_FAILED") }
		if entry.LUID != luid { continue }
		matches++
		if entry.FirstUnicastAddress != nil || entry.FirstAnycastAddress != nil || entry.FirstMulticastAddress != nil {
			return fmt.Errorf("PARK_IP_NOT_EMPTY")
		}
		if reason := oracleAdapterDNSProblem(entry); reason != "" { return fmt.Errorf("%s", reason) }
	}
	if matches != 1 { return fmt.Errorf("PARK_INTERFACE_QUERY_FAILED") }
	return verifyOracleRecoveryIdentity(luid)
}

'''
RECOVERY = '''// RecoverOracleAdapter is reachable only through the pinned SYSTEM recovery
// child. Its parent supplies a protected fresh-creation receipt after proving
// the creator exited. This function independently fences every mutation to the
// fixed GUID, exact LUID, alias, type and down state. It never opens an adapter
// by name, deletes a driver, or accepts a general interface target.
func RecoverOracleAdapter(value uint64, restore func(uint64) error) error {
	oracleAdapterMutex.Lock()
	defer oracleAdapterMutex.Unlock()
	if value == 0 || restore == nil || oraclePreparedAdapter != nil { return fmt.Errorf("ORPHAN_IDENTITY_FAILED") }
	luid := winipcfg.LUID(value)
	if err := verifyOracleRecoveryIdentity(luid); err != nil { return err }
	// The service already attested the dead creator and its receipt. Native
	// restore touches only a matching durable owner+PnP journal; no journal
	// is an idempotent read-only result. Never remove an unrestored device.
	if err := restore(value); err != nil { return err }
	flushErr := flushOracleRecoveryInterface(luid)
	if flushErr != nil && flushErr.Error() == "ORPHAN_IDENTITY_FAILED" { return flushErr }
	absent, err := oracleRecoveryAbsent()
	if err != nil { return fmt.Errorf("ORPHAN_VERIFY_FAILED") }
	if absent { return nil }
	// A crashed creator may leave IP-stack references after its device is gone.
	// Only a successful fresh Create gives this process deletion ownership. A
	// Create collision is refused; OpenAdapter is deliberately never a fallback.
	if err = verifyOracleRecoveryIdentity(luid); err != nil { return err }
	created, err := wintun.CreateAdapter("OracleProxy", TunnelType, generateGUIDByDeviceName("OracleProxy"))
	if err != nil { return fmt.Errorf("ORPHAN_RECREATE_FAILED") }
	fresh := winipcfg.LUID(created.LUID())
	err = verifyOracleRecoveryIdentity(fresh)
	if err == nil { err = flushOracleRecoveryInterface(fresh) }
	// WintunCloseAdapter has void ABI. The wrapper's nominal error is not an
	// absence proof. Close only this successful Create's own creator handle.
	created.Close()
	if err != nil && err.Error() == "ORPHAN_IDENTITY_FAILED" { return err }
	// Auto-generated routes or a detached device's DNS API may reject a flush.
	// That never grants success while a row remains. A successful independent
	// table query after closing our creator is the sole completion proof.
	for attempt := 0; attempt < 30; attempt++ {
		absent, queryErr := oracleRecoveryAbsent()
		if queryErr != nil { return fmt.Errorf("ORPHAN_VERIFY_FAILED") }
		if absent { return nil }
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil { return err }
	if flushErr != nil { return flushErr }
	return fmt.Errorf("ORPHAN_VERIFY_FAILED")
}

func verifyOracleRecoveryIdentity(luid winipcfg.LUID) error {
	fail := fmt.Errorf("ORPHAN_IDENTITY_FAILED")
	expected := generateGUIDByDeviceName("OracleProxy")
	guid, err := luid.GUID()
	if err != nil || *guid != *expected { return fail }
	roundTrip, err := winipcfg.LUIDFromGUID(expected)
	if err != nil || roundTrip != luid { return fail }
	row, err := luid.Interface()
	if err != nil || row.InterfaceLUID != luid || row.InterfaceGUID != *expected ||
		row.Alias() != "OracleProxy" || row.Description() != "sing-tun Tunnel" ||
		row.Type != winipcfg.IfTypePropVirtual || row.OperStatus != winipcfg.IfOperStatusDown { return fail }
	rows, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormal)
	if err != nil { return fail }
	matches := 0
	for _, entry := range rows {
		if entry.Alias() == "OracleProxy" || entry.InterfaceGUID == *expected {
			if entry.InterfaceLUID != luid || entry.InterfaceGUID != *expected || entry.Alias() != "OracleProxy" { return fail }
			matches++
		}
	}
	if matches != 1 { return fail }
	return nil
}

func flushOracleRecoveryInterface(luid winipcfg.LUID) error {
	// Revalidate the same immutable interface identity before each phase.
	if err := verifyOracleRecoveryIdentity(luid); err != nil { return err }
	addresses, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil { return fmt.Errorf("ORPHAN_IP_CLEANUP_FAILED") }
	for i := range addresses {
		if addresses[i].InterfaceLUID == luid {
			if err = addresses[i].Delete(); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) { return fmt.Errorf("ORPHAN_IP_CLEANUP_FAILED") }
		}
	}
	if absent, queryErr := oracleRecoveryAbsent(); queryErr == nil && absent { return nil }
	if err = verifyOracleRecoveryIdentity(luid); err != nil { return err }
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil { return fmt.Errorf("ORPHAN_ROUTE_CLEANUP_FAILED") }
	for i := range routes {
		if routes[i].InterfaceLUID == luid {
			if err = routes[i].Delete(); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) { return fmt.Errorf("ORPHAN_ROUTE_CLEANUP_FAILED") }
		}
	}
	if absent, queryErr := oracleRecoveryAbsent(); queryErr == nil && absent { return nil }
	if err = verifyOracleRecoveryIdentity(luid); err != nil { return err }
	// Recovery requires the Windows 10 1809+ DNS API directly. Do not fall back
	// to netsh/PowerShell or execute any command based on interface metadata.
	empty, err := windows.UTF16PtrFromString("")
	if err != nil { return fmt.Errorf("ORPHAN_DNS_CLEANUP_FAILED") }
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		settings := &winipcfg.DnsInterfaceSettings{Version: winipcfg.DnsInterfaceSettingsVersion1,
			Flags: winipcfg.DnsInterfaceSettingsFlagNameserver | winipcfg.DnsInterfaceSettingsFlagSearchList,
			NameServer: empty, SearchList: empty}
		if family == windows.AF_INET6 { settings.Flags |= winipcfg.DnsInterfaceSettingsFlagIPv6 }
		if err = winipcfg.SetInterfaceDnsSettings(*generateGUIDByDeviceName("OracleProxy"), settings); err != nil {
			if absent, queryErr := oracleRecoveryAbsent(); queryErr == nil && absent { return nil }
			return fmt.Errorf("ORPHAN_DNS_CLEANUP_FAILED")
		}
	}
	addresses, err = winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil { return fmt.Errorf("ORPHAN_IP_CLEANUP_FAILED") }
	for _, entry := range addresses { if entry.InterfaceLUID == luid { return fmt.Errorf("ORPHAN_IP_CLEANUP_FAILED") } }
	routes, err = winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil { return fmt.Errorf("ORPHAN_ROUTE_CLEANUP_FAILED") }
	for _, entry := range routes { if entry.InterfaceLUID == luid { return fmt.Errorf("ORPHAN_ROUTE_CLEANUP_FAILED") } }
	servers, err := luid.DNS()
	if err != nil || len(servers) != 0 { return fmt.Errorf("ORPHAN_DNS_CLEANUP_FAILED") }
	return nil
}

func oracleRecoveryAbsent() (bool, error) {
	rows, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormal)
	if err != nil { return false, err }
	expected := generateGUIDByDeviceName("OracleProxy")
	for _, row := range rows {
		if row.Alias() == "OracleProxy" || row.InterfaceGUID == *expected { return false, nil }
	}
	return true, nil
}

'''
DORMANT_RECOVERY = '''// RecoverDormantOracleAdapter handles only a dead creator's unconfigured
// standby orphan while the authenticated parent is persistently Off. Unlike
// guarded recovery it never removes addresses, routes or DNS. Native snapshots
// must prove only Windows-generated local address/route metadata remains
// before a fresh Create is attempted. A Down row alone never permits recovery.
func RecoverDormantOracleAdapter(value uint64, restore func(uint64) error, departed func(uint64, uint64, error) error, preparedOnly bool) error {
	oracleAdapterMutex.Lock()
	defer oracleAdapterMutex.Unlock()
	if value == 0 || restore == nil || departed == nil || oraclePreparedAdapter != nil { return fmt.Errorf("ORPHAN_IDENTITY_FAILED") }
	luid := winipcfg.LUID(value)
	if err := verifyOracleDormantEmpty(luid); err != nil { return err }
	// The service already attested the dead creator and its receipt. Native
	// restore touches only a matching durable owner+PnP journal; no journal
	// is an idempotent read-only result. Never remove an unrestored device.
	wasDeparted := false
	if preparedOnly {
		// The private parent recorded this exact fresh creator and revoked
		// this phase before any activation/park. Both original binding stores
		// must be empty. No writer is used while proving the old SWD disappeared.
		if err := departed(value, 0, nil); err != nil { return err }
		wasDeparted = true
	} else if err := restore(value); err != nil {
		if proofErr := departed(value, 0, err); proofErr != nil { return proofErr }
		wasDeparted = true
	}
	// A live/existing device or packet session must cause Create to collide.
	// Never open/adopt it. Only this successful fresh Create grants a creator
	// handle that this helper may close; no packet session is started here.
	if err := verifyOracleRecoveryIdentity(luid); err != nil {
		// The old IP Helper projection can disappear after the independent
		// SWD witness. Reject any alias/GUID collision or enumeration error.
		absent, queryErr := oracleRecoveryAbsent()
		if !wasDeparted || queryErr != nil || !absent { return err }
	}
	created, err := wintun.CreateAdapter("OracleProxy", TunnelType, generateGUIDByDeviceName("OracleProxy"))
	if err != nil { return fmt.Errorf("DORMANT_RECREATE_FAILED") }
	fresh := winipcfg.LUID(created.LUID())
	err = verifyOracleDormantEmpty(fresh)
	if err == nil && wasDeparted { err = departed(value, uint64(fresh), nil) }
	// Always close our own fresh creator, including on a failed native audit.
	// WintunCloseAdapter has void ABI; inspect the native table independently.
	created.Close()
	if err != nil { return err }
	for attempt := 0; attempt < 30; attempt++ {
		absent, queryErr := oracleRecoveryAbsent()
		if queryErr != nil { return fmt.Errorf("DORMANT_VERIFY_FAILED") }
		if absent { return nil }
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("DORMANT_VERIFY_FAILED")
}

func verifyOracleDormantEmpty(luid winipcfg.LUID) error {
	if err := verifyOracleRecoveryIdentity(luid); err != nil { return err }
	addresses, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil { return fmt.Errorf("DORMANT_IP_QUERY_FAILED") }
	// Windows creates IPv6 link-local metadata even for a fresh sessionless
	// adapter. Admit only native automatic origins and /64, never manual,
	// unknown, IPv4, or routable addresses. Keep the exact audited addresses
	// and prefixes so an unrelated link-local route cannot grant recovery.
	automaticAddresses := make(map[netip.Addr]bool)
	automaticPrefixes := make(map[netip.Prefix]bool)
	for _, entry := range addresses {
		if entry.InterfaceLUID != luid { continue }
		// Interface membership comes only from the native exact LUID. Compare
		// IPv6 bytes without a textual scope; never derive ownership from zone.
		address := entry.Address.Addr().WithZone("")
		if entry.Address.Family != windows.AF_INET6 || !address.Is6() || !address.IsLinkLocalUnicast() ||
			entry.PrefixOrigin != winipcfg.PrefixOriginWellKnown ||
			(entry.SuffixOrigin != winipcfg.SuffixOriginLinkLayerAddress && entry.SuffixOrigin != winipcfg.SuffixOriginRandom) ||
			entry.OnLinkPrefixLength != 64 || automaticAddresses[address] {
			return fmt.Errorf("DORMANT_IP_NOT_EMPTY")
		}
		automaticAddresses[address] = true
		automaticPrefixes[netip.PrefixFrom(address, 64).Masked()] = true
	}
	if err = verifyOracleRecoveryIdentity(luid); err != nil { return err }
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil { return fmt.Errorf("DORMANT_ROUTE_QUERY_FAILED") }
	for _, entry := range routes {
		if entry.InterfaceLUID != luid { continue }
		prefix := entry.DestinationPrefix.Prefix()
		nextHop := entry.NextHop.Addr().WithZone("")
		// MIB_IPPROTO_LOCAL is native RouteProtocolLocal, not NetMgmt/manual.
		// Reasons are fixed classifications, never raw native route metadata.
		if entry.Protocol != winipcfg.RouteProtocolLocal { return fmt.Errorf("DORMANT_ROUTE_PROTOCOL_NOT_LOCAL") }
		if !prefix.IsValid() { return fmt.Errorf("DORMANT_ROUTE_DESTINATION_UNSAFE") }
		if prefix.Addr().Is4() {
			if entry.NextHop.Family != windows.AF_INET || !nextHop.Is4() || !nextHop.IsUnspecified() {
				return fmt.Errorf("DORMANT_ROUTE_NEXT_HOP_UNSAFE")
			}
			// A fresh Windows adapter also has these two automatic IPv4 local
			// routes without any IPv4 unicast address. No subprefix, APIPA,
			// loopback, ordinary subnet, default or gateway route is admitted.
			if prefix != netip.PrefixFrom(netip.AddrFrom4([4]byte{224, 0, 0, 0}), 4) &&
				prefix != netip.PrefixFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), 32) {
				return fmt.Errorf("DORMANT_ROUTE_DESTINATION_UNSAFE")
			}
		} else {
			if entry.NextHop.Family != windows.AF_INET6 || !nextHop.Is6() || !nextHop.IsUnspecified() {
				return fmt.Errorf("DORMANT_ROUTE_NEXT_HOP_UNSAFE")
			}
			// IPv6 remains restricted to exact audited /64 or /128 plus
			// Windows' automatic interface multicast route ff00::/8.
			if !prefix.Addr().Is6() || (!automaticPrefixes[prefix] &&
				!(prefix.Bits() == 128 && automaticAddresses[prefix.Addr()]) &&
				prefix != netip.PrefixFrom(netip.AddrFrom16([16]byte{0xff}), 8)) {
				return fmt.Errorf("DORMANT_ROUTE_DESTINATION_UNSAFE")
			}
		}
	}
	if err = verifyOracleRecoveryIdentity(luid); err != nil { return err }
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeAll)
	if err != nil { return fmt.Errorf("DORMANT_DNS_QUERY_FAILED") }
	matches := 0
	for _, entry := range adapters {
		if entry == nil { return fmt.Errorf("DORMANT_DNS_QUERY_FAILED") }
		if entry.LUID != luid { continue }
		matches++
		if entry.OperStatus != winipcfg.IfOperStatusDown || entry.FriendlyName() != "OracleProxy" ||
			entry.Description() != "sing-tun Tunnel" || entry.IfType != winipcfg.IfTypePropVirtual {
			return fmt.Errorf("ORPHAN_IDENTITY_FAILED")
		}
		// An owned, Down interface can retain inherited or legacy DNS metadata.
		// Explicit Off already uses ordinary direct DNS; destroying this stopped
		// resource neither activates nor migrates that metadata. Do not read it,
		// use it for routing/execution, or flush/set DNS on any interface here.
	}
	// A successful full native snapshot may omit an already detached interface.
	// Its exact native identity and inactive local-only data path were audited
	// independently above. This makes no claim about persisted DNS settings.
	// Duplicate native entries remain ambiguous and must not grant recovery.
	if matches > 1 { return fmt.Errorf("DORMANT_DNS_QUERY_FAILED") }
	return verifyOracleRecoveryIdentity(luid)
}

'''
BODY = '''func addRouteList(luid winipcfg.LUID, destinations []netip.Prefix, gateway4 netip.Addr, gateway6 netip.Addr, metric uint32) error {
	row := winipcfg.MibIPforwardRow2{}
	row.Init()
	row.InterfaceLUID = luid
	row.Metric = metric
	nextHop4 := row.NextHop
	nextHop6 := row.NextHop
	if gateway4.IsValid() {
		nextHop4.SetAddr(gateway4)
	}
	if gateway6.IsValid() {
		nextHop6.SetAddr(gateway6)
	}
	rows := make([]winipcfg.MibIPforwardRow2, len(destinations))
	for i, destination := range destinations {
		rows[i] = row
		if err := rows[i].DestinationPrefix.SetPrefix(destination); err != nil {
			return err
		}
		if destination.Addr().Is4() {
			rows[i].NextHop = nextHop4
		} else {
			rows[i].NextHop = nextHop6
		}
	}
	// Oracle Proxy modification: bound Windows route notifications to four
	// concurrent calls. In particular, excluding one relay /32 produces many
	// prefixes. Each worker owns its row and error slot; activation waits for
	// EVERY call, including when one fails, before adapter teardown can run.
	errs := make([]error, len(rows))
	var pending sync.WaitGroup
	workers := make(chan struct{}, 4)
	for i := range rows {
		workers <- struct{}{}
		pending.Add(1)
		go func(i int) {
			defer pending.Done()
			defer func() { <-workers }()
			errs[i] = rows[i].Create()
		}(i)
	}
	pending.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

'''


def patched(original):
    if hashlib.sha256(original).hexdigest() != PREIMAGE:
        raise ValueError('PINNED_WINDOWS_TUN_SOURCE_REQUIRED')
    source = original.decode('utf-8')
    start = source.index('\tadapter, err := wintun.CreateAdapter(options.Name,')
    end = source.index('\n\tnativeTun :=', start)
    source = source[:start] + '\tadapter, err := openOracleAdapter(options.Name)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n' + source[end:]
    source = source.replace('func New(options Options)', CACHE + RECOVERY + DORMANT_RECOVERY + PARKED + 'func New(options Options)', 1)
    old = '\t\tt.session.End()\n\t\tt.adapter.Close()'
    new = '''\t\tt.session.End()
		if t.options.Name == "OracleProxy" {
			err = t.prepareOracleAdapter()
			if err != nil {
				t.adapter.Close()
			}
		} else {
			t.adapter.Close()
		}'''
    if source.count(old) != 1:
        raise ValueError('PINNED_ADAPTER_CLOSE_REQUIRED')
    source = source.replace(old, new, 1)
    start = source.index('func addRouteList(')
    end = source.index('func generateGUIDByDeviceName(', start)
    return (source[:start] + BODY + source[end:]).encode('utf-8')


def patched_interface(original):
    # Upstream 9920e8469dfc also disables WeakHostSend on unrelated devices.
    # Preserve the tunnel-only repair logic and observe other interfaces read-only.
    if hashlib.sha256(original).hexdigest() != INTERFACE_PREIMAGE:
        raise ValueError('PINNED_WINDOWS_INTERFACE_SOURCE_REQUIRED')
    source = original.decode('utf-8')
    start = source.index('\t\t\t// InitializeIpInterfaceEntry')
    end = source.index('\n\t\t}\n\t}\n}', start)
    warning = '''			if t.options.Logger != nil {
				t.options.Logger.Warn(addressFamilyName(family), " weak host send enabled on ", interfaceName,
					", leaving non-tunnel interface unchanged")
			}'''
    return (source[:start] + warning + source[end:]).encode('utf-8')


def patched_wintun(original):
    if hashlib.sha256(original).hexdigest() != WINTUN_PREIMAGE:
        raise ValueError('PINNED_WINTUN_BINDING_SOURCE_REQUIRED')
    source = original.decode('utf-8')
    source = source.replace('import (\n', 'import (\n\t"os"\n', 1)
    marker = '\tprocWintunCreateAdapter'
    source = source.replace(marker, '\tprocWintunSetLogger               = modwintun.NewProc("WintunSetLogger")\n' + marker, 1)
    return source.replace('func closeAdapter(', WINTUN_WITNESS + 'func closeAdapter(', 1).encode('utf-8')


def main():
    if sys.argv[1:]:
        raise ValueError('NO_ARGUMENTS_SUPPORTED')
    tun = patched(TARGET.read_bytes())
    wintun = patched_wintun(WINTUN_TARGET.read_bytes())
    interface = patched_interface(INTERFACE_TARGET.read_bytes())
    TARGET.write_bytes(tun)
    INTERFACE_TARGET.write_bytes(interface)
    WINTUN_TARGET.write_bytes(wintun)
    print('PINNED_WINDOWS_ROUTE_CREATION_PATCH=PASS')


if __name__ == '__main__':
    main()
