package state

import (
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

type (
	KID uint32
	EID uint32
	FID uint32
)

const (
	NoKey  KID = ^KID(0)
	NoEra  EID = ^EID(0)
	NoFact FID = ^FID(0)
)

type Role uint8

const (
	RoleSubject Role = iota
	RoleNode
	RoleWireGuard
	RoleInvite
	RoleRoot
	RoleFreshness
	RolePool
)

type span struct {
	off uint32
	n   uint32
}

type Key struct {
	ID        op.KeyID
	Alg       sig.Alg
	Bytes     [sig.MaxKeySize]byte
	Role      Role
	Owner     uint32
	Counter   uint64
	Day       uint32
	DayCount  uint32
	Dead      bool
	Label     span
	RevokedAt uint64
}

func (k Key) Raw() []byte {
	if k.Alg == sig.P256 {
		return k.Bytes[:sig.P256KeySize]
	}
	return k.Bytes[:sig.Ed25519KeySize]
}

type Era struct {
	RefAuthor   KID
	RefCounter  uint64
	Subject     KID
	Issuer      EID
	Author      KID
	Caps        span
	NodeLimit   uint32
	DeviceLimit uint32
	FactLimit   uint32
	Term        uint64
	ClosedAt    uint64
	Guards      [params.GuardsCap]KID
	NGuards     uint8
}

type FactKind uint8

const (
	FactNode FactKind = iota
	FactTag
	FactAllow
	FactRoute
	FactInvite
	FactPool
)

type Fact struct {
	Kind       FactKind
	RefAuthor  KID
	RefCounter uint64
	RefIndex   uint32
	Basis      EID
	Author     KID
	GoneAt     uint64
	ViaInvite  bool
	Ext        uint32
}

type Node struct {
	Key         KID
	WireGuard   KID
	Personal    bool
	Subject     KID
	Area        span
	Name        span
	HasIPv4     bool
	IPv4        [4]byte
	LifetimeEnd uint64
}

type TagEnd struct {
	User    bool
	Subject KID
	Path    span
}

type Attached struct {
	Node     FID
	Path     span
	Prefixes span
}

type Allow struct {
	Source      TagEnd
	Destination TagEnd
	Ports       span
	Prefixes    span
}

type Pool struct {
	Key         KID
	Area        span
	MemberLimit uint32
}

type Invite struct {
	Key          KID
	Tags         span
	Owner        span
	Remaining    uint32
	Expiry       uint64
	NodeLifetime uint64
}
