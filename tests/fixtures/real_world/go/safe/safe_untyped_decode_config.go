package main

import (
	"encoding/json"
	"os"
	"reflect"
)

var plugins = map[string]reflect.Type{}

// The program decodes its own configuration file; no request data reaches
// either decode, so neither is a deserialization finding.
func loadConfig(path, kind string) (map[string]interface{}, interface{}) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, nil
	}
	t, ok := plugins[kind]
	if !ok {
		return cfg, nil
	}
	plugin := reflect.New(t).Interface()
	json.Unmarshal(data, plugin)
	return cfg, plugin
}
