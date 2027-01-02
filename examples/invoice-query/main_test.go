package main

import (
	"bytes"
	"os"
	"testing"
)

func TestReadmeQuickStart(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(readme, source) {
		t.Fatal("update the quick start in README.md to match examples/invoice-query/main.go")
	}
}
