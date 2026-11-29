package main

import (
	"os"
	"strings"
	"testing"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func fileMap(m map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if v, ok := m[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
}

func goodEnv() map[string]string {
	return map[string]string{
		"TG_BOT_TOKEN": "tok-secret", "TG_CHAT_ID": "-1003820944879",
		"UF_API_URL": "http://hub:8080", "UF_API_TOKEN": "api-secret",
	}
}

func TestConfigFromEnv(t *testing.T) {
	c, err := configFromEnv(envMap(goodEnv()), fileMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.TGToken != "tok-secret" || c.APIToken != "api-secret" || c.Chat != -1003820944879 ||
		c.Thread != 0 || c.TZName != "Europe/Moscow" || len(c.Admins) != 0 || c.APIURL != "http://hub:8080" {
		t.Fatalf("defaults: %+v", c)
	}

	e := goodEnv()
	e["TG_THREAD_ID"] = " 8611 "
	e["TG_ADMIN_IDS"] = "1, 22 ,,333"
	e["TZ_NAME"] = "Asia/Tbilisi"
	c, err = configFromEnv(envMap(e), fileMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Thread != 8611 || !c.Admins[1] || !c.Admins[22] || !c.Admins[333] || len(c.Admins) != 3 || c.TZName != "Asia/Tbilisi" {
		t.Fatalf("parsed: %+v", c)
	}

	// *_FILE is read and trimmed.
	e = goodEnv()
	delete(e, "TG_BOT_TOKEN")
	delete(e, "UF_API_TOKEN")
	e["TG_BOT_TOKEN_FILE"] = "/run/secrets/tg_token"
	e["UF_API_TOKEN_FILE"] = "/run/secrets/api_token"
	c, err = configFromEnv(envMap(e), fileMap(map[string]string{
		"/run/secrets/tg_token": "  file-tok\n", "/run/secrets/api_token": "file-api\r\n",
	}))
	if err != nil || c.TGToken != "file-tok" || c.APIToken != "file-api" {
		t.Fatalf("files: %+v %v", c, err)
	}
}

func TestConfigFromEnvErrors(t *testing.T) {
	cases := []struct {
		name   string
		drop   string
		set    map[string]string
		files  map[string]string
		wantIn string
	}{
		{"no token", "TG_BOT_TOKEN", nil, nil, "TG_BOT_TOKEN"},
		{"no chat", "TG_CHAT_ID", nil, nil, "TG_CHAT_ID"},
		{"no api url", "UF_API_URL", nil, nil, "UF_API_URL"},
		{"no api token", "UF_API_TOKEN", nil, nil, "UF_API_TOKEN"},
		{"bad chat", "", map[string]string{"TG_CHAT_ID": "abc-secret"}, nil, "TG_CHAT_ID"},
		{"bad thread", "", map[string]string{"TG_THREAD_ID": "x-secret"}, nil, "TG_THREAD_ID"},
		{"bad admins", "", map[string]string{"TG_ADMIN_IDS": "1,x-secret"}, nil, "TG_ADMIN_IDS"},
		{"missing file", "TG_BOT_TOKEN", map[string]string{"TG_BOT_TOKEN_FILE": "/nope"}, nil, "TG_BOT_TOKEN_FILE"},
		{"empty file", "UF_API_TOKEN", map[string]string{"UF_API_TOKEN_FILE": "/e"}, map[string]string{"/e": " \n"}, "UF_API_TOKEN_FILE"},
	}
	for _, tc := range cases {
		e := goodEnv()
		delete(e, tc.drop)
		for k, v := range tc.set {
			e[k] = v
		}
		_, err := configFromEnv(envMap(e), fileMap(tc.files))
		if err == nil {
			t.Errorf("%s: no error", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantIn) {
			t.Errorf("%s: %q does not name %s", tc.name, err, tc.wantIn)
		}
		for _, secret := range []string{"secret", "tok-", "api-"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error leaks a value: %q", tc.name, err)
			}
		}
	}
}
