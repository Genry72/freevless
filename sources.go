package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed sources.json
var embeddedSources []byte

type source struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	VPS    bool   `json:"vps"`
	Mobile bool   `json:"mobile"`
}

func loadSources() ([]source, error) {
	var src []source
	if err := json.Unmarshal(embeddedSources, &src); err != nil {
		return nil, fmt.Errorf("parse embedded sources.json: %w", err)
	}
	if len(src) == 0 {
		return nil, fmt.Errorf("embedded sources.json is empty")
	}
	return src, nil
}

func defaultSources() []source {
	src, err := loadSources()
	if err != nil {
		panic(err)
	}
	return src
}

func sourcesForMode(mode string) ([]source, error) {
	src, err := loadSources()
	if err != nil {
		return nil, err
	}
	out := make([]source, 0, len(src))
	for _, s := range src {
		switch mode {
		case "vps":
			if s.VPS {
				out = append(out, s)
			}
		case "mobile":
			if s.Mobile {
				out = append(out, s)
			}
		default:
			return nil, fmt.Errorf("unknown mode %q", mode)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no sources enabled for mode %q", mode)
	}
	return out, nil
}
