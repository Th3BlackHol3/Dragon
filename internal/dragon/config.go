package dragon

import (
	"encoding/json"
	"fmt"
	"os"
)

func LoadJSONConfig(path string) (Config, error) {
	var cfg Config
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err = json.Unmarshal(b, &cfg); err != nil {
		return cfg, fmt.Errorf("parse JSON config: %w", err)
	}
	cfg.ConfigFile = path
	return cfg, nil
}
