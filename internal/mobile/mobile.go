// Package mobile tells mobile operators apart by the network a proxy's exit
// address belongs to: an ASN the operator is known by, or its name in the
// organization the geo database gives. MVNOs (Sber, T-Mobile, Tinkoff) ride
// a host network and show as that network.
package mobile

import (
	"slices"
	"strings"
)

// Operator ids. Other is a known network that is no mobile operator of the
// list; "" is unknown.
const (
	MTS        = "mts"
	Beeline    = "beeline"
	MegaFon    = "megafon"
	T2         = "t2"
	Yota       = "yota"
	Rostelecom = "rostelecom"
	Motiv      = "motiv"
	Win        = "win"
	Kcell      = "kcell"
	BeelineKZ  = "beeline-kz"
	Tele2KZ    = "tele2-kz"
	A1BY       = "a1-by"
	MTSBY      = "mts-by"
	LifeBY     = "life-by"
	Other      = "other"
)

// Operators lists every id an admin may pin, in the order the UI offers them.
var Operators = []string{MTS, Beeline, MegaFon, T2, Yota, Rostelecom, Motiv, Win, Kcell, BeelineKZ, Tele2KZ, A1BY, MTSBY, LifeBY, Other}

// Known reports whether id is an operator id.
func Known(id string) bool { return slices.Contains(Operators, id) }

// byASN are the networks the operators' mobile users leave from.
var byASN = map[string]string{
	"as8359":  MTS,     // MTS PJSC
	"as28884": MTS,     // MTS Siberia
	"as3216":  Beeline, // PJSC VimpelCom
	"as16345": Beeline, // VimpelCom mobile
	"as31133": MegaFon, // MegaFon PJSC
	"as25159": MegaFon, // MegaFon Moscow
	"as15378": T2,      // T2 Mobile (ex-Tele2 Russia)
	"as12958": T2,      // T2 Mobile
	"as12389": Rostelecom,
	"as29355": Kcell,
	"as21299": BeelineKZ, // Kar-Tel
	"as48503": Tele2KZ,   // Mobile Telecom-Service (Tele2/Altel)
	"as42772": A1BY,
	"as25106": MTSBY,
	"as44087": LifeBY,
}

// byName are fragments of the organization name, lower case; the first that
// matches wins, so the specific ones come first.
var byName = []struct{ frag, id string }{
	{"yota", Yota}, {"scartel", Yota},
	{"motiv", Motiv},
	{"k-telecom", Win}, {"win mobile", Win},
	{"kcell", Kcell},
	{"kar-tel", BeelineKZ},
	{"mobile telecom-service", Tele2KZ}, {"altel", Tele2KZ},
	{"unitary enterprise a1", A1BY}, {"a1 belarus", A1BY},
	{"mobile teleSystems jllc", MTSBY}, {"mts belarus", MTSBY},
	{"life:)", LifeBY}, {"belarusian telecommunications network", LifeBY},
	{"t2 mobile", T2}, {"tele2", T2},
	{"vimpelcom", Beeline}, {"beeline", Beeline},
	{"megafon", MegaFon},
	{"mobile telesystems", MTS}, {"mts pjsc", MTS}, {"mts ojsc", MTS},
	{"rostelecom", Rostelecom},
}

// Operator names the operator of a network ("" when nothing matches).
func Operator(asn, org string) string {
	if id, ok := byASN[strings.ToLower(strings.TrimSpace(asn))]; ok {
		return id
	}
	o := strings.ToLower(org)
	if o == "" {
		return ""
	}
	for _, n := range byName {
		if strings.Contains(o, strings.ToLower(n.frag)) {
			return n.id
		}
	}
	return Other
}
