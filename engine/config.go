package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// ConfigVersion is the format of the configuration text.
const ConfigVersion = 1

// configFile is the configuration as text: every setting, and nothing about
// the account (no session, keys or certificates).
type configFile struct {
	SmartVPN int `json:"smartvpn"`
	Settings
}

// ExportConfig writes the settings as indented JSON.
func ExportConfig(s Settings) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	enc.Encode(configFile{SmartVPN: ConfigVersion, Settings: s})
	return b.String()
}

// ImportConfig reads configuration text and checks it. Unknown fields are
// errors, so a typo doesn't silently drop a setting.
func ImportConfig(text string) (Settings, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	f := configFile{Settings: DefaultSettings()}
	if err := dec.Decode(&f); err != nil {
		return Settings{}, fmt.Errorf("configuration: %w", err)
	}
	if dec.More() {
		return Settings{}, fmt.Errorf("configuration: unexpected text after the closing brace")
	}
	if f.SmartVPN > ConfigVersion {
		return Settings{}, fmt.Errorf("configuration is format %d; this SmartVPN reads up to %d", f.SmartVPN, ConfigVersion)
	}
	if err := f.Settings.Validate(); err != nil {
		return Settings{}, fmt.Errorf("configuration: %w", err)
	}
	return f.Settings, nil
}
