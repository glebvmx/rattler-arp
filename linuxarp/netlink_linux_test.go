package linuxarp

import (
	"encoding/binary"
	"syscall"
	"testing"
)

func notification(kind uint16, device uint32) []byte {
	size := syscall.NLMSG_HDRLEN + syscall.SizeofIfInfomsg
	if kind == syscall.RTM_NEWADDR || kind == syscall.RTM_DELADDR {
		size = syscall.NLMSG_HDRLEN + syscall.SizeofIfAddrmsg
	}
	data := make([]byte, size)
	binary.NativeEndian.PutUint32(data, uint32(size))
	binary.NativeEndian.PutUint16(data[4:], kind)
	data[syscall.NLMSG_HDRLEN] = syscall.AF_INET
	binary.NativeEndian.PutUint32(data[syscall.NLMSG_HDRLEN+4:], device)
	return data
}

func TestLinkNotices(t *testing.T) {
	other := notification(syscall.RTM_NEWLINK, 3)
	if changed, err := notices(other, 777); changed || err != nil {
		t.Fatalf("unrelated interface: %t, %v", changed, err)
	}
	for _, kind := range []uint16{syscall.RTM_NEWLINK, syscall.RTM_DELLINK, syscall.RTM_NEWADDR, syscall.RTM_DELADDR} {
		data := append(other, notification(kind, 777)...)
		if changed, err := notices(data, 777); !changed || err != nil {
			t.Errorf("missed notice %d: %t, %v", kind, changed, err)
		}
	}
	reused := append(notification(syscall.RTM_DELLINK, 777), notification(syscall.RTM_NEWLINK, 777)...)
	if changed, err := notices(reused, 777); !changed || err != nil {
		t.Fatalf("reused interface not invalidated: %t, %v", changed, err)
	}
}

func TestNotificationLoss(t *testing.T) {
	addr := notification(syscall.RTM_NEWADDR, 777)
	short := notification(syscall.RTM_NEWLINK, 777)
	binary.NativeEndian.PutUint32(short, syscall.NLMSG_HDRLEN+4)
	badFamily := notification(syscall.RTM_DELADDR, 777)
	badFamily[syscall.NLMSG_HDRLEN] = syscall.AF_INET6
	for _, data := range [][]byte{
		nil, addr[:10], addr[:len(addr)-1], short, badFamily, append(addr, 1),
		notification(syscall.NLMSG_OVERRUN, 777), notification(syscall.NLMSG_ERROR, 777),
		notification(syscall.RTM_NEWADDR, 0),
		append(addr, notification(syscall.NLMSG_OVERRUN, 777)...),
	} {
		if _, err := notices(data, 777); err == nil {
			t.Errorf("trusted incomplete notification %x", data)
		}
	}
	kernel := &syscall.SockaddrNetlink{Groups: groupIPv4Addr}
	if invalid, err := parseNotice(addr, 0, kernel, 777); !invalid || err != nil {
		t.Fatalf("kernel notification ignored: %t, %v", invalid, err)
	}
	for _, flags := range []int{syscall.MSG_TRUNC, syscall.MSG_CTRUNC} {
		if _, err := parseNotice(addr, flags, kernel, 777); err == nil {
			t.Fatalf("accepted truncated NETLINK_ROUTE data %#x", flags)
		}
	}
	for _, peer := range []syscall.Sockaddr{nil, &syscall.SockaddrNetlink{}, &syscall.SockaddrNetlink{Pid: 12, Groups: groupIPv4Addr}} {
		if _, err := parseNotice(addr, 0, peer, 777); err == nil {
			t.Fatalf("trusted sender %+v", peer)
		}
	}
}

func FuzzNotices(f *testing.F) {
	f.Add(notification(syscall.RTM_NEWLINK, 42))
	f.Add(notification(syscall.RTM_DELADDR, 88))
	f.Fuzz(func(t *testing.T, input []byte) {
		if _, err := notices(input, 42); err != nil {
			return
		}
		combined := append(notification(syscall.RTM_DELLINK, 42), input...)
		if invalid, err := notices(combined, 42); !invalid || err != nil {
			t.Fatalf("valid trailing data hid interface deletion: %v", err)
		}
	})
}
