package fake

// HomeLab is a small network like the owner's: a Catalyst core switch, a
// router behind it (CDP), an access point (LLDP only, no SNMP), servers, a PC
// and a WiFi port with several clients.
//
//	core (192.168.99.1, cred "core")
//	  Gi4/0/1  (1)  trunk/VLAN 100 -> rtr Gi0/1/0 (CDP, 10.0.8.2, cred "core")
//	  Gi4/0/2  (2)  VLAN 1  PC        3c:7c:3f:00:00:02
//	  Te4/0/39 (3)  VLAN 3  OMV       a8:a1:59:00:00:03
//	  Te4/0/47 (4)  VLAN 8  WiFi AP (LLDP "ap-living") + phones
//	  Te4/0/48 (5)  VLAN 8  down
//	  Vlan3    (6)  SVI
//	  Vlan8    (7)  SVI
func HomeLab() *Net {
	n := New()
	core := n.Add("192.168.99.1", "core")
	core.Switch("core", "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT3K_CAA-UNIVERSALK9-M), Version 16.12.14, RELEASE SOFTWARE (fc3)",
		".1.3.6.1.4.1.9.1.2066", 1_000_000, "WS-C3850-48XS", "FOC1234X0AB", []Port{
			{Index: 1, Name: "Gi4/0/1", Alias: "Link to ISR", Type: 6, Speed: 1000, Up: true, VLAN: 100, Trunk: true},
			{Index: 2, Name: "Gi4/0/2", Type: 6, Speed: 1000, Up: true, VLAN: 1},
			{Index: 3, Name: "Te4/0/39", Alias: "OMV", Type: 6, Speed: 10000, Up: true, VLAN: 3},
			{Index: 4, Name: "Te4/0/47", Alias: "WiFi", Type: 6, Speed: 1000, Up: true, VLAN: 8},
			{Index: 5, Name: "Te4/0/48", Type: 6, Speed: 10000, Up: false, VLAN: 8},
			{Index: 6, Name: "Vl3", Type: 53, Speed: 1000, Up: true},
			{Index: 7, Name: "Vl8", Type: 53, Speed: 1000, Up: true},
		})
	core.CiscoVLAN(1, "default", map[int][]string{2: {"3c:7c:3f:00:00:02"}, 1: {"00:aa:bb:00:00:01"}})
	core.CiscoVLAN(3, "SERVERS", map[int][]string{3: {"a8:a1:59:00:00:03"}, 1: {"00:aa:bb:00:00:01"}})
	core.CiscoVLAN(8, "WIFI", map[int][]string{4: {"f0:9f:c2:00:00:04", "da:11:22:33:44:01", "b8:27:eb:00:00:05"}})
	core.CiscoVLAN(100, "Link_To_ISR", map[int][]string{1: {"00:aa:bb:00:00:01"}})
	core.ARP(6, "192.168.2.181", "a8:a1:59:00:00:03")
	core.ARP(7, "192.168.8.2", "f0:9f:c2:00:00:04")
	core.ARP(7, "192.168.8.50", "da:11:22:33:44:01")
	core.ARP(7, "192.168.8.51", "b8:27:eb:00:00:05")
	core.CDP(1, 1, "rtr.home.lan(FGL2222)", "GigabitEthernet0/1/0", "cisco C1111-8PLTEEA", "10.0.8.2")
	core.LLDP(4, 1, "ap-living", "eth0", "f0:9f:c2:00:00:04", "192.168.8.2")

	rtr := n.Add("10.0.8.2", "core")
	rtr.Switch("rtr.home.lan", "Cisco IOS Software [Cupertino], ISR Software (ARMV8EL_LINUX_IOSD-UNIVERSALK9_IAS-M), Version 17.9.5, RELEASE SOFTWARE",
		".1.3.6.1.4.1.9.1.2556", 2_000_000, "C1111-8PLTEEA", "FGL2222", []Port{
			{Index: 1, Name: "Gi0/0/0", Alias: "CenturyLink", Type: 6, Speed: 1000, Up: true},
			{Index: 2, Name: "Gi0/1/0", Alias: "to core", Type: 6, Speed: 1000, Up: true},
		})
	rtr.ARP(2, "10.0.8.1", "00:cc:00:00:00:01")
	rtr.ARP(2, "192.168.2.10", "3c:7c:3f:00:00:02")
	rtr.CDP(2, 1, "core", "GigabitEthernet4/0/1", "cisco WS-C3850-48XS", "192.168.99.1")
	return n
}
