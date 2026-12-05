package genesis

import (
	"crypto/sha256"
	"reflect"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func seedKey(f *testing.F, alg sig.Alg, seed string) Key {
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(alg, s[:])
	if err != nil {
		f.Fatal(err)
	}
	p := k.Public()
	o, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		f.Fatal(err)
	}
	return KeyOf(o)
}

func FuzzParse(f *testing.F) {
	g := Genesis{ChainID: "writ-x", Time: 1, AppVersion: 1, Params: params.Default(), Threshold: 1,
		RootKeys: []Key{seedKey(f, sig.Ed25519, "root")},
		Anchors: []Anchor{{Validator: validator, Freshness: seedKey(f, sig.Ed25519, "anchor"), Endpoint: "203.0.113.7:26668/26666/0102030405060708090a0b0c0d0e0f1011121314"},
			{Validator: "02" + validator[2:], Freshness: seedKey(f, sig.P256, "other"), Endpoint: "[2001:db8::7]:26668/26666/1102030405060708090a0b0c0d0e0f1011121314"}}}
	if _, err := g.State(); err != nil {
		f.Fatal(err)
	}
	b, err := Marshal(&g)
	if err != nil {
		f.Fatal(err)
	}
	if back, err := Parse(b); err != nil || !reflect.DeepEqual(back, g) {
		f.Fatalf("the seed does not parse back to its genesis: %v\n%s", err, b)
	}
	f.Add(b)
	full := g
	full.ChainID, full.Time, full.AppVersion, full.Threshold = "writ-full", 1800000000, 1, 2
	full.Params = params.Params{Limits: op.Limits{MaxList: 100, MaxPathDepth: 5}, NotAfterWindow: 3 * params.Day, OrphanWindow: 2 * params.Day,
		Quarantine: params.Day, DailyOps: 50, NetworkPrefix: params.ULA{0xfd, 1, 2, 3, 4, 5}, NetworkName: params.MustLabel("corp")}
	full.RootKeys = []Key{seedKey(f, sig.Ed25519, "root"), seedKey(f, sig.P256, "root2"), seedKey(f, sig.Ed25519, "root3")}
	if _, err := full.State(); err != nil {
		f.Fatal(err)
	}
	if out, err := Marshal(&full); err != nil || string(out) != fullGenesis {
		f.Fatalf("the full genesis marshals as:\n%s", out)
	}
	if back, err := Parse([]byte(fullGenesis)); err != nil || !reflect.DeepEqual(back, full) {
		f.Fatalf("the full genesis parses as %+v: %v", back, err)
	}
	f.Add([]byte(fullGenesis))
	f.Add([]byte(`{"chain_id": "x", "time": 1, "unknown": 1}`))
	f.Add([]byte(`{"chain_id": "x", "params": {"NetworkName": "Writ"}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := Parse(b)
		if err != nil {
			return
		}
		g.State()
		for _, a := range g.Anchors {
			a.Op()
		}
		out, err := Marshal(&g)
		if err != nil {
			if g.Params.Validate() == nil {
				t.Fatalf("a valid genesis does not marshal: %v", err)
			}
			return
		}
		back, err := Parse(out)
		if err != nil || !reflect.DeepEqual(back, g) {
			t.Fatalf("round trip: %v\n%s", err, out)
		}
		if again, err := Marshal(&back); err != nil || string(again) != string(out) {
			t.Fatalf("not canonical: %v", err)
		}
	})
}

const fullGenesis = `{
  "chain_id": "writ-full",
  "time": 1800000000,
  "app_version": 1,
  "params": {
    "Limits": {
      "MaxList": 100,
      "MaxPathDepth": 5
    },
    "NotAfterWindow": 259200,
    "OrphanWindow": 172800,
    "Quarantine": 86400,
    "DailyOps": 50,
    "NetworkPrefix": "fd01:203:405::/48",
    "NetworkName": "corp"
  },
  "root_keys": [
    {
      "alg": "ed25519",
      "public": "17806f3f20fcbc6910d6e792c5f27d7dffea4f1252afdfa527d742a868ed8783"
    },
    {
      "alg": "p256",
      "public": "0355fb27e7f1a7f32a1691ccd5f3c2fd048a1d4fe3fe551053c87a95de0e5676a3"
    },
    {
      "alg": "ed25519",
      "public": "1a37e62a89330c692507a908abdfbb7b87803333be955c3575b7a6f31ba9928c"
    }
  ],
  "threshold": 2,
  "anchors": [
    {
      "validator": "0100000000000000000000000000000000000000000000000000000000000000",
      "freshness": {
        "alg": "ed25519",
        "public": "5fdb16a2a324b61080415e517b2b5acbbddbb31aaf02d4b8481b63f8c7086c69"
      },
      "endpoint": "203.0.113.7:26668/26666/0102030405060708090a0b0c0d0e0f1011121314"
    },
    {
      "validator": "0200000000000000000000000000000000000000000000000000000000000000",
      "freshness": {
        "alg": "p256",
        "public": "02307eef925f2d94ae4fa5338d1a4c8a604986c4ca0024e81de417612b749ac81f"
      },
      "endpoint": "[2001:db8::7]:26668/26666/1102030405060708090a0b0c0d0e0f1011121314"
    }
  ]
}
`
