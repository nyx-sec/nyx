package audit

import (
	"fmt"
	"os"
)

func consoleOutput() {
	fmt.Fprintln(os.Stdout, os.Getenv("DISPLAY_NAME"))
}
