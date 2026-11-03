package op

import (
	"github.com/crn4/writ/codec"
)

type Kind uint8

const (
	KindGrant Kind = iota + 1
	KindExtend
	KindRevokeEra
	KindRevokeSubject
	KindRotate
	KindEnroll
	KindInvite
	KindAssert
	KindRetract
	KindRetire
	KindAdopt
	KindAnchorSet
	KindRootKeys
	KindPool
	kindEnd
)

func (k Kind) Valid() bool {
	return k >= KindGrant && k < kindEnd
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
	Guards      Subjects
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

type Rotate struct {
	New PubKey
}

type Replace struct {
	Node     FactRef
	Transfer bool
}

type Enroll struct {
	Node       PubKey
	WireGuard  [WireGuardKeySize]byte
	ByInvite   bool
	Owner      Owner
	Name       []byte
	HasIPv4    bool
	IPv4       [4]byte
	Tags       Paths
	HasReplace bool
	Replace    Replace
}

type Invite struct {
	Key          PubKey
	Tags         Paths
	Owner        Path
	Enrollments  uint32
	Expiry       uint64
	NodeLifetime uint64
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

type Anchor struct {
	Validator ValidatorKey
	Freshness PubKey
}

type AnchorSet struct {
	Remove Validators
	Add    Anchors
}

type RootKeys struct {
	Keys      PubKeys
	Threshold uint8
}

type Body struct {
	Grant         Grant
	Extend        Extend
	RevokeEra     RevokeEra
	RevokeSubject RevokeSubject
	Rotate        Rotate
	Enroll        Enroll
	Invite        Invite
	Assert        Assert
	Retract       Retract
	Retire        Retire
	Adopt         Adopt
	AnchorSet     AnchorSet
	RootKeys      RootKeys
	Pool          Pool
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
	case KindRotate:
		b.Rotate = Rotate{}
		return b.Rotate.decode(d, lim)
	case KindEnroll:
		b.Enroll = Enroll{}
		return b.Enroll.decode(d, lim)
	case KindInvite:
		b.Invite = Invite{}
		return b.Invite.decode(d, lim)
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
	case KindRotate:
		return b.Rotate.Append(dst)
	case KindEnroll:
		return b.Enroll.Append(dst)
	case KindInvite:
		return b.Invite.Append(dst)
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
	}
	return dst
}

func (b *Body) cosigners(k Kind) int {
	switch k {
	case KindGrant, KindRotate, KindInvite, KindPool:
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
