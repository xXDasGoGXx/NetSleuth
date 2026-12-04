package inventory

import "strings"

// kinds turn a maker into a likely kind of device, for devices with no name.
// A hint, shown as "probably ...", never as fact.
var kinds = []struct{ maker, kind string }{
	{"proxmox", "Proxmox virtual machine"},
	{"qemu/kvm", "virtual machine"},
	{"docker", "container"},
	{"vmware", "virtual machine"},
	{"amazon", "Echo, Fire TV or Kindle"},
	{"ring", "Ring doorbell or camera"},
	{"ecobee", "thermostat"},
	{"nest", "Nest thermostat, camera or speaker"},
	{"google", "Google/Nest speaker, Chromecast or phone"},
	{"lifi labs", "LIFX smart bulb"},
	{"philips lighting", "Hue bridge"},
	{"signify", "Hue bridge"},
	{"sonos", "Sonos speaker"},
	{"roku", "Roku"},
	{"apple", "Apple device"},
	{"samsung", "Samsung TV or phone"},
	{"lg electronics", "LG TV"},
	{"vizio", "Vizio TV"},
	{"sleep number", "Sleep Number bed"},
	{"espressif", "smart plug or other ESP32 gadget"},
	{"tuya", "smart plug or gadget"},
	{"shelly", "Shelly smart relay"},
	{"altobeam", "camera, TV or gadget with a WiFi module"},
	{"realtek", "PC or gadget network card"},
	{"intel", "PC or laptop"},
	{"raspberry", "Raspberry Pi"},
	{"tp-link", "TP-Link access point, switch or smart plug"},
	{"ubiquiti", "Ubiquiti access point or switch"},
	{"netgear", "Netgear router, switch or access point"},
	{"hewlett packard enterprise", "HPE/Aruba switch, access point or server"},
	{"hewlett packard", "HP printer or PC"},
	{"brother", "printer"},
	{"canon", "printer or camera"},
	{"epson", "printer"},
	{"nintendo", "game console"},
	{"sony", "PlayStation or Sony TV"},
	{"microsoft", "Xbox or Surface"},
	{"asrock", "PC or server"},
	{"asustek", "PC, laptop or router"},
	{"cisco", "Cisco network device"},
	{"lanner", "Lanner network appliance"},
}

// Kind guesses what a device is from its maker ("" when nothing useful).
func Kind(vendor string, randomized bool) string {
	if randomized {
		return "phone, tablet or laptop (private address)"
	}
	v := strings.ToLower(vendor)
	if v == "" {
		return ""
	}
	for _, k := range kinds {
		if strings.Contains(v, k.maker) {
			return k.kind
		}
	}
	return ""
}
