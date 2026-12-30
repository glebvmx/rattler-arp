package linuxarp

import (
	"encoding/binary"
	"errors"
	"syscall"
)

// Multicast bit masks from linux/rtnetlink.h.
const (
	groupLink     = 0x1
	groupIPv4Addr = 0x10
)

var errNotice = errors.New("unreliable rtnetlink notification")

func openMonitor() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	addr := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groupLink | groupIPv4Addr}
	if err := syscall.Bind(fd, addr); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// A notification invalidates the whole generation. No attribute in its
// payload authorizes a new binding. Only the fixed header and index matter.
func notices(data []byte, index int) (bool, error) {
	if len(data) == 0 {
		return false, errNotice
	}
	match := false
	order := binary.NativeEndian
	for len(data) != 0 {
		if len(data) < syscall.NLMSG_HDRLEN {
			return false, errNotice
		}
		size := int(order.Uint32(data))
		if size < syscall.NLMSG_HDRLEN || size > len(data) {
			return false, errNotice
		}
		body := data[syscall.NLMSG_HDRLEN:size]
		switch order.Uint16(data[4:]) {
		case syscall.RTM_NEWLINK, syscall.RTM_DELLINK:
			if len(body) < syscall.SizeofIfInfomsg {
				return false, errNotice
			}
		case syscall.RTM_NEWADDR, syscall.RTM_DELADDR:
			if len(body) < syscall.SizeofIfAddrmsg || body[0] != syscall.AF_INET {
				return false, errNotice
			}
		default:
			// Includes NLMSG_OVERRUN and NLMSG_ERROR. This is a
			// notification-only socket with no requests in flight.
			return false, errNotice
		}
		// ifi_index and ifa_index both start at byte four.
		device := order.Uint32(body[4:])
		if device == 0 || device > 0x7fffffff {
			return false, errNotice
		}
		match = match || int(device) == index
		aligned := (size + 3) &^ 3
		if aligned > len(data) {
			return false, errNotice
		}
		data = data[aligned:]
	}
	return match, nil
}

func parseNotice(data []byte, flags int, from syscall.Sockaddr, index int) (bool, error) {
	peer, ok := from.(*syscall.SockaddrNetlink)
	if !ok || peer.Pid != 0 || (peer.Groups != groupLink && peer.Groups != groupIPv4Addr) ||
		flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		return false, errNotice
	}
	return notices(data, index)
}

// Only an empty receive queue after a clean drain establishes no change.
// Bound the drain so unrelated continuous churn cannot stall the caller.
func changed(fd, index int) (bool, error) {
	var data [65536]byte
	for range 64 {
		n, _, flags, from, err := syscall.Recvmsg(fd, data[:], nil, 0)
		if err == syscall.EAGAIN {
			return false, nil
		}
		if err != nil {
			return false, err // includes ENOBUFS
		}
		invalid, err := parseNotice(data[:n], flags, from, index)
		if invalid || err != nil {
			return invalid, err
		}
	}
	return false, errNotice
}
