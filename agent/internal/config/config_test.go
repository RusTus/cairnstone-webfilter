package config

import "testing"

func TestCheckBox(t *testing.T) {
	for _, ok := range []string{"https://filter.example.com", "https://filter.example.com:8443/", " https://192.0.2.1 "} {
		if _, err := CheckBox(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://filter.example.com", "filter.example.com", "https://x/path", "https://u:p@x", ""} {
		if _, err := CheckBox(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSaveLoad(t *testing.T) {
	p := t.TempDir() + "/a/config.json"
	if err := Save(p, Config{Box: "https://x", ID: "1", Key: "k"}); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil || c.Key != "k" {
		t.Fatalf("%+v %v", c, err)
	}
}
