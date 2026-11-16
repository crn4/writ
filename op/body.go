package op

import (
	"github.com/crn4/writ/codec"
)

type Kind uint8

const (
	KindGrant         Kind = 1
	KindExtend        Kind = 2
	KindRevokeEra     Kind = 3
	KindRevokeSubject Kind = 4
	KindEnroll        Kind = 6
	KindAssert        Kind = 8
	KindRetract       Kind = 9
	KindRetire        Kind = 10
	KindAdopt         Kind = 11
	KindAnchorSet     Kind = 12
	KindRootKeys      Kind = 13
	KindPool          Kind = 14
	KindUpgrade       Kind = 15
)

func (k Kind) Valid() bool {
	switch k {
	case KindGrant, KindExtend, KindRevokeEra, KindRevokeSubject, KindEnroll, KindAssert,
		KindRetract, KindRetire, KindAdopt, KindAnchorSet, KindRootKeys, KindPool, KindUpgrade:
		return true
	}
	return false
}

func (k Kind) IsRevoke() bool {
	return k == KindRevokeEra || k == KindRevokeSubject
}

type Grant struct {
	Subject     PubKey
	Label       []byte
	Caps        Caps
	NodeLimit   uint32
	DeviceLimit uint32
	FactLimit   uint32
	Term        uint64
}

type Extend struct {
	Era  EraRef
	Term uint64
}

type RevokeEra struct {
	Era EraRef
}

type RevokeSubject struct {
	Subject KeyID
}

type Replace struct {
	Node     FactRef
	Transfer bool
}

type Enroll struct {
	Node       PubKey
	WireGuard  [WireGuardKeySize]byte
	Owner      Owner
	Name       []byte
	HasIPv4    bool
	IPv4       [4]byte
	Tags       Paths
	HasReplace bool
	Replace    Replace
}

type Pool struct {
	Key         PubKey
	Tags        Paths
	Owner       Path
	MemberLimit uint32
}

type FactKind uint8

const (
	FactTag   FactKind = 0
	FactAllow FactKind = 1
	FactRoute FactKind = 2
)

type Fact struct {
	Kind        FactKind
	Node        FactRef
	Tag         Path
	Source      Tag
	Destination Tag
	Ports       PortRanges
	Prefixes    Prefixes
	DNS         Addresses
}

type Assert struct {
	Fact Fact
}

type Retract struct {
	Facts FactRefs
}

type Retire struct {
	Node FactRef
}

type Adopt struct {
	Eras  EraRefs
	Facts FactRefs
}

type ValidatorKey [32]byte

type Endpoint struct {
	Addr    Address
	Port    uint16
	P2PPort uint16
	NodeID  [20]byte
}

type Anchor struct {
	Validator   ValidatorKey
	Freshness   PubKey
	HasEndpoint bool
	Endpoint    Endpoint
}

type AnchorSet struct {
	Remove Validators
	Add    Anchors
}

type RootKeys struct {
	Keys      PubKeys
	Threshold uint8
}

type Upgrade struct {
	Version uint64
	At      uint64
}

type Body struct {
	Grant         Grant
	Extend        Extend
	RevokeEra     RevokeEra
	RevokeSubject RevokeSubject
	Enroll        Enroll
	Assert        Assert
	Retract       Retract
	Retire        Retire
	Adopt         Adopt
	AnchorSet     AnchorSet
	RootKeys      RootKeys
	Pool          Pool
	Upgrade       Upgrade
}

func (b *Body) decode(d *codec.Decoder, lim *Limits, k Kind) error {
	switch k {
	case KindGrant:
		b.Grant = Grant{}
		return b.Grant.decode(d, lim)
	case KindExtend:
		b.Extend = Extend{}
		return b.Extend.decode(d, lim)
	case KindRevokeEra:
		b.RevokeEra = RevokeEra{}
		return b.RevokeEra.decode(d, lim)
	case KindRevokeSubject:
		b.RevokeSubject = RevokeSubject{}
		return b.RevokeSubject.decode(d, lim)
	case KindEnroll:
		b.Enroll = Enroll{}
		return b.Enroll.decode(d, lim)
	case KindAssert:
		b.Assert = Assert{}
		return b.Assert.decode(d, lim)
	case KindRetract:
		b.Retract = Retract{}
		return b.Retract.decode(d, lim)
	case KindRetire:
		b.Retire = Retire{}
		return b.Retire.decode(d, lim)
	case KindAdopt:
		b.Adopt = Adopt{}
		return b.Adopt.decode(d, lim)
	case KindAnchorSet:
		b.AnchorSet = AnchorSet{}
		return b.AnchorSet.decode(d, lim)
	case KindRootKeys:
		b.RootKeys = RootKeys{}
		return b.RootKeys.decode(d, lim)
	case KindPool:
		b.Pool = Pool{}
		return b.Pool.decode(d, lim)
	case KindUpgrade:
		b.Upgrade = Upgrade{}
		return b.Upgrade.decode(d)
	}
	return ErrValue
}

func (b *Body) append(dst []byte, k Kind) []byte {
	switch k {
	case KindGrant:
		return b.Grant.Append(dst)
	case KindExtend:
		return b.Extend.Append(dst)
	case KindRevokeEra:
		return b.RevokeEra.Append(dst)
	case KindRevokeSubject:
		return b.RevokeSubject.Append(dst)
	case KindEnroll:
		return b.Enroll.Append(dst)
	case KindAssert:
		return b.Assert.Append(dst)
	case KindRetract:
		return b.Retract.Append(dst)
	case KindRetire:
		return b.Retire.Append(dst)
	case KindAdopt:
		return b.Adopt.Append(dst)
	case KindAnchorSet:
		return b.AnchorSet.Append(dst)
	case KindRootKeys:
		return b.RootKeys.Append(dst)
	case KindPool:
		return b.Pool.Append(dst)
	case KindUpgrade:
		return b.Upgrade.Append(dst)
	}
	return dst
}

func (b *Body) cosigners(k Kind) int {
	switch k {
	case KindGrant, KindPool:
		return 1
	case KindEnroll:
		if b.Enroll.HasReplace && b.Enroll.Replace.Transfer {
			return 2
		}
		return 1
	case KindAnchorSet:
		return b.AnchorSet.Add.Len()
	case KindRootKeys:
		return b.RootKeys.Keys.Len()
	}
	return 0
}
