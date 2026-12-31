package host

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"

	"github.com/glebvmx/rattler-arp/oracle"
)

// Lease describes an already validated DHCPACK using chaddr identity.
// Expires is an absolute millisecond deadline on the caller's monotonic clock.
type Lease struct {
	IP, Server, XID uint32
	Subnet          netip.Prefix
	Expires         uint64
}

// Notice carries an address owner notification. Decline is a DHCP payload
// for broadcast from 0.0.0.0:68 to 255.255.255.255:67. No socket is opened.
type Notice struct {
	Action       oracle.Action
	Active, Lost uint32
	Decline      []byte
	RetryAt      uint64
}

// Client keeps one detector across address changes on the same link.
type Client struct {
	detector oracle.ACD
	lease    Lease
	retry    uint64
	last     uint64
}

func NewClient(iface uint32, vlan uint16, mac uint64) (*Client, error) {
	if iface == 0 || (vlan > 4094 && vlan != 65535) || mac == 0 || mac >= 1<<48 || mac&(1<<40) != 0 {
		return nil, ErrInvalid
	}
	return &Client{detector: oracle.ACD{Key: oracle.Key{Interface: iface, VLAN: vlan}, MAC: mac}}, nil
}

// Candidate uniformly selects from 169.254.1.0 through 169.254.254.255.
// Never retry the immediately conflicting address.
func Candidate(previous uint32) uint32 {
	const first, count = 0xa9fe0100, 254 * 256
	if previous < first || previous >= first+count {
		return first + rand.Uint32N(count)
	}
	v := first + rand.Uint32N(count-1)
	if v >= previous {
		v++
	}
	return v
}

// Begin starts probing a Link-Local candidate or an acknowledged lease.
// A conflict cooldown survives a change of candidate.
func (c *Client) Begin(s oracle.State, now uint64, l Lease) (oracle.State, Notice, error) {
	return c.begin(s, now, l, jitter())
}

func jitter() []byte { return binary.BigEndian.AppendUint16(nil, uint16(rand.Uint32N(1001))) }

func (c *Client) begin(s oracle.State, now uint64, l Lease, delay []byte) (oracle.State, Notice, error) {
	if c.detector.Phase != 0 || now < c.retry || !Permit(l.IP, l.Subnet, OnLink) {
		return s, Notice{}, ErrInvalid
	}
	if address(l.IP).IsLinkLocalUnicast() {
		if l.Server != 0 || l.Expires != 0 || l.Subnet.Bits() != 16 {
			return s, Notice{}, ErrInvalid
		}
	} else if l.Expires <= now || l.Server == l.IP || !Permit(l.Server, netip.PrefixFrom(address(l.Server), 32), Internal) {
		return s, Notice{}, ErrInvalid
	}
	next, n, err := c.advance(s, now, 11, l.IP, delay)
	if err == nil {
		c.lease = l
	}
	return next, n, err
}

// Renew extends the same bound address using a validated renewal ACK.
func (c *Client) Renew(now uint64, l Lease) error {
	if now > ^uint64(0)-60000 || now < c.last || c.detector.Phase < 5 || now >= c.lease.Expires || l.Expires <= now ||
		l.IP != c.lease.IP || l.Server != c.lease.Server || l.Subnet != c.lease.Subnet {
		return ErrInvalid
	}
	c.lease = l
	c.last = now
	return nil
}

// Deadline returns the next poll time. Schedule it again after every event.
func (c *Client) Deadline() (uint64, bool) {
	q := c.detector
	if q.Phase == 0 {
		return 0, false
	}
	deadline := c.lease.Expires
	if q.Phase < 6 {
		at := q.At + uint64(q.Wait)
		if deadline == 0 || at < deadline {
			deadline = at
		}
		return deadline, true
	}
	return deadline, deadline != 0
}

// Step processes an incoming ARP frame, or one timer poll when frame is nil.
// Expiration takes precedence over all other work, even on a delayed poll.
func (c *Client) Step(s oracle.State, now uint64, frame []byte) (oracle.State, Notice, error) {
	kind := uint8(12)
	if frame != nil {
		kind = 7
	}
	if c.lease.Expires != 0 && now >= c.lease.Expires {
		kind, frame = 14, nil
	}
	return c.advance(s, now, kind, c.detector.Key.IP, frame)
}

func (c *Client) advance(s oracle.State, now uint64, kind uint8, ip uint32, frame []byte) (oracle.State, Notice, error) {
	if now < c.last || now < s.Now || now > ^uint64(0)-60000 {
		return s, Notice{}, ErrInvalid
	}
	k := c.detector.Key
	k.IP = ip
	if kind == 12 && frame == nil {
		frame = jitter()
	}
	next, q, a := oracle.ACDStep(s, c.detector, oracle.Event{Key: k, MAC: c.detector.MAC, Kind: kind, Now: now, Data: frame})
	if a.Kind == 3 {
		c.last = now
		return next, Notice{}, ErrInvalid
	}
	c.detector, c.last = q, now
	n := Notice{Action: a}
	if q.Phase >= 5 {
		n.Active = q.Key.IP
	}
	// A static neighbor mismatch also reports conflict but leaves
	// the detector active. Only a reset relinquishes the local address.
	if q.Phase == 0 && (kind == 14 || a.Kind == 4) {
		n.Lost = ip
		if a.Kind == 4 && c.lease.Server != 0 {
			n.Decline = decline(q.MAC, c.lease)
			c.retry = now + 10000
		}
		if q.Conflicts >= 10 {
			c.retry = max(c.retry, q.RateAt+60000)
		}
		n.RetryAt = max(now, c.retry)
		c.lease = Lease{}
	}
	return next, n, nil
}

func decline(mac uint64, l Lease) []byte {
	b := make([]byte, 300)
	copy(b, []byte{1, 1, 6, 0})
	binary.BigEndian.PutUint32(b[4:], l.XID)
	for i := 0; i < 6; i++ {
		b[33-i] = byte(mac >> (8 * i))
	}
	copy(b[236:], []byte{99, 130, 83, 99, 53, 1, 4, 54, 4})
	binary.BigEndian.PutUint32(b[245:], l.Server)
	copy(b[249:], []byte{50, 4})
	binary.BigEndian.PutUint32(b[251:], l.IP)
	b[255] = 255
	return b
}
