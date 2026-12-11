# iPhone over USB with fileshare-linux on Arch and Aurora

Goal: fileshare-linux runs one session with the iPhone over **Wi-Fi (lane 1)** plus **USB
tethering (lane 2)**, and stripes transfers over both.

Facts that shape this guide (from fileshare-linux 3fd9b8f):

* Stock fileshare-linux has **no IP-over-USB lane**. Its `usb` medium is Android accessory mode,
  and `bluetooth` is Classic RFCOMM. An iPhone can use neither. The iPhone's USB link shows up only
  as another interface in `fileshare-linux doctor`. Use a fileshare-linux build with the `usbnet` medium (section 5)
  to get a real `usbnet` lane.
* **Bluetooth LE is discovery-only in FFSP** (a 0xFCF1 beacon, no GATT), and fileshare-linux does
  not start that beacon. So "alongside BLE" means: keep `bluetoothd` running if you like, but the
  iPhone makes first contact by IP address. Leave `bluetooth` out of `--mediums` for an iPhone.
* On the iPhone, USB networking only exists while **Personal Hotspot** is on. The iPhone is the
  DHCP server on `172.20.10.0/28` (phone `172.20.10.1`). Linux gets an address like
  `172.20.10.2`. This needs a carrier plan that allows hotspot.

## 1. Packages

**Arch**

```sh
sudo pacman -S --needed usbmuxd libimobiledevice networkmanager
# to build fileshare-linux:
sudo pacman -S --needed rustup base-devel pkgconf dbus wayland git
rustup default stable
```

**Aurora** (Universal Blue, Fedora Kinoite base, image-based): check what the image already ships
before layering anything.

```sh
rpm -q usbmuxd libimobiledevice libimobiledevice-utils
# only for the ones reported missing:
sudo rpm-ostree install usbmuxd libimobiledevice-utils
systemctl reboot
```

Build fileshare-linux in a toolbox, not on the host:

```sh
toolbox create crown && toolbox enter crown
sudo dnf install -y rust cargo gcc pkgconf-pkg-config dbus-devel wayland-devel git
```

The `ipheth` driver is part of the stock kernels of both distros. Nothing to install.

## 2. Pair and trust the iPhone

1. Plug the iPhone in with a data cable and unlock it.
2. Make sure usbmuxd is running. udev starts it when an Apple device appears:
   ```sh
   systemctl status usbmuxd
   ```
3. Pair, then tap **Trust** on the phone and enter the passcode:
   ```sh
   idevicepair pair
   idevicepair validate        # expect: SUCCESS: Validated pairing with device <UDID>
   ```
4. On the iPhone: **Settings › Personal Hotspot › Allow Others to Join** = on. Keep the phone
   unlocked the first time.

## 3. Find the interface and give it a stable name

```sh
sudo modprobe ipheth
lsmod | grep ipheth
# which interface is the iPhone?
for i in /sys/class/net/*; do
  d=$(basename "$(readlink -f "$i/device/driver" 2>/dev/null)")
  [ "$d" = ipheth ] && echo "$(basename "$i") is the iPhone"
done
ip -br addr
```

USB interface names depend on the port (for example `enp0s20f0u2`). This systemd `.link` file
names it `iphone0` whichever port you use. On Aurora `/etc` is writable, so the same file works.

```sh
sudo tee /etc/systemd/network/10-iphone-usb.link >/dev/null <<'EOF'
[Match]
Driver=ipheth

[Link]
Name=iphone0
EOF
sudo udevadm control --reload
# unplug and replug the iPhone, then:
ip -br link show iphone0
```

## 4. Address it (NetworkManager, the default on both)

```sh
sudo nmcli connection add type ethernet ifname iphone0 con-name iphone-usb \
     ipv4.method auto ipv4.route-metric 700 ipv6.method ignore connection.autoconnect yes
sudo nmcli connection up iphone-usb
ip -4 addr show iphone0          # expect 172.20.10.x/28
ip route | grep iphone0          # expect a default route via 172.20.10.1 metric 700
```

**Keep the default route on `iphone0`, with a high metric.** Do not set
`ipv4.never-default yes`. fileshare-linux finds an interface's address by asking the kernel for a
route *through that one device* (`SO_BINDTODEVICE` + `connect`). A tether with no route on it is
skipped as if it were absent. Metric 700 keeps your normal Wi-Fi/Ethernet as the internet route.

If NetworkManager had already made a "Wired connection N" for the phone, delete it so the two
profiles don't race: `nmcli connection delete "Wired connection 2"`.

**systemd-networkd instead (Arch without NetworkManager):**

```sh
sudo tee /etc/systemd/network/20-iphone-usb.network >/dev/null <<'EOF'
[Match]
Name=iphone0

[Network]
DHCP=ipv4

[DHCPv4]
RouteMetric=700
EOF
sudo systemctl enable --now systemd-networkd
```

### Firewall

fileshare-linux listens on **7423/tcp** (Wi-Fi) and, with the `usbnet` medium, **7424/tcp** on `iphone0`.

* Arch has no firewall by default. With ufw: `sudo ufw allow in on iphone0 to any port 7424 proto tcp`
  and `sudo ufw allow 7423/tcp`.
* Aurora uses firewalld:
  ```sh
  firewall-cmd --get-active-zones
  sudo firewall-cmd --permanent --zone=trusted --change-interface=iphone0
  sudo firewall-cmd --permanent --add-port=7423/tcp      # on the Wi-Fi interface's zone
  sudo firewall-cmd --reload
  ```

## 5. Build fileshare-linux with the usbnet lane

The workspace expects `ffsp-protocol` next to it, and its UI crate at `../crownui/crownui` and
`../crownui/crowntest` (relative to the parent folder):

```sh
mkdir -p ~/src && cd ~/src
git clone https://github.com/Crown-OS/ffsp-protocol
git clone https://github.com/Crown-OS/fileshare-linux
# plus the crownui checkout the workspace points at (~/src/crownui)
cd fileshare-linux
# the usbnet medium is in fileshare-linux's fix/consent-and-hardening branch until it is merged
cargo build --release
sudo install -m755 target/release/fileshare-linux /usr/local/bin/   # Aurora: ~/.local/bin
```

The `usbnet` change:

* `net.rs`: marks interfaces whose driver is `ipheth` (or `cdc_ncm` on Apple vendor `05ac`) as
  USB tethers, keeps them out of `preferred_interface()` (the Wi-Fi listener), and adds
  `usb_tether_interface()`.
* `tcp.rs`: `TcpMedium::bind_with(addr, profile)`. The engine groups lanes by the channel's
  profile, so the tether lane is `LaneProfile::USB_ACCESSORY` (radio group USB). With the Wi-Fi
  profile it would contend with Wi-Fi and never stripe.
* `session.rs` / `main.rs`: a new `usbnet` medium (`--usbnet-port`, default 7424). It is invited
  as `Medium::UsbAccessory` with endpoint `172.20.10.x:7424`, and the iPhone dials that address
  over its wired interface. `usbnet` cannot be first and cannot be combined with `usb`.
* `doctor.rs`: lists the tether as `usb-tether` instead of `wi-fi`.

## 6. Check and run

```sh
fileshare-linux doctor
#   wi-fi        yes 192.168.1.20 (wlan0)
#   usb-tether   yes 172.20.10.2 (iphone0)

# receive from the iPhone (Wi-Fi first, then the USB lane is invited):
fileshare-linux --mediums wifi,usbnet receive --destination ~/Downloads

# or send to it:
fileshare-linux --mediums wifi,usbnet send ~/Videos/clip.mov
```

In the CrownLink app, enter the Linux **Wi-Fi** address (the `wi-fi` line from `doctor`) and port
7423, then tap Connect. Expected log on Linux: `Wi-Fi connected`, then
`listening on the USB tether … 172.20.10.2:7424`, `USB tether connected`, then
`lane joined the session medium=USB lane=2`. The transfer report then lists lane 1 WifiInfra and lane 2
UsbAccessory with bytes on both.

Without the `usbnet` medium, use `--mediums wifi`. You get a single-lane Wi-Fi session, and the tether goes
unused.

## 7. Troubleshooting

| Symptom | Check |
|---|---|
| No `iphone0` / no ipheth interface | Phone unlocked and trusted (`idevicepair validate`)? Personal Hotspot on? `journalctl -k | grep -i ipheth`. Try another cable (charge-only cables have no data lines). |
| Interface up but no 172.20.10.x address | `nmcli connection up iphone-usb`. Toggle Personal Hotspot off and on. Some carriers block hotspot entirely. |
| `doctor` doesn't list `usb-tether` | No default route on `iphone0` (see section 4), or the build doesn't have the `usbnet` medium. |
| `no iPhone USB tether is up` at invite | Same checks. The tether must be up before you run `receive`/`send`. |
| iPhone app says it couldn't join lane 2 | iOS sometimes reports the hotspot bridge as "other", not wired ethernet. FFSPKit falls back to a `bridge*` interface. Also check that the firewall allows 7424 on `iphone0`. |
| Wi-Fi lane never connects | Phone and laptop on the same network, client isolation off on the access point, port 7423 open, Local Network permission granted to the app. |
| Lane 1 dies right after connecting | Suite mismatch shows up as an authentication failure. Keep `SuitePolicy.detectFromPeer` in the app. |

**Not verified on hardware.** No iPhone, USB port or Arch/Aurora machine was available here. The
commands follow the stock packages and drivers, and the Linux side of the `usbnet` change compiles. Two
things need checking on a real setup: how iOS classifies the hotspot's USB interface, and whether
a phone joined to Wi-Fi keeps its USB tether up while Personal Hotspot is on.
