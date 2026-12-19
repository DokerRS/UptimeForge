package mobile

import "testing"

func TestOperator(t *testing.T) {
	for _, c := range []struct{ asn, org, want string }{
		{"AS8359", "", MTS},
		{"as31133", "PJSC MegaFon", MegaFon},
		{"as999999", "PJSC VimpelCom", Beeline},
		{"", "T2 Mobile LLC", T2},
		{"as1", "Scartel LLC (Yota)", Yota},
		{"as1", "Hetzner Online GmbH", Other},
		{"", "", ""},
		{"as12389", "PJSC Rostelecom", Rostelecom},
	} {
		if got := Operator(c.asn, c.org); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.asn, c.org, got, c.want)
		}
	}
	for _, id := range Operators {
		if !Known(id) {
			t.Fatal(id)
		}
	}
	if Known("vodafone") {
		t.Fatal("unknown id accepted")
	}
}
