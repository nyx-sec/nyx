package main

import (
	"fmt"
	"os"
)

// The config path comes from the process environment, which whoever starts
// the program controls.  Reading the file it names is the intended
// behaviour, not a traversal.
func main() {
	path := os.Getenv("APP_CONFIG_PATH")
	data, err := os.ReadFile(path)
	if err != nil {
		os.Exit(1)
	}
	fmt.Println(len(data))
}
