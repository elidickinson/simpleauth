package main

import (
	"fmt"
	"log"
	"os"

	"golang.org/x/crypto/bcrypt"
)

// cost 12 matches the simpleauth server's bcryptCost (main.go).
const cost = 12

func main() {
	if len(os.Args) != 3 {
		log.Fatal("Usage: crypt USERNAME PASSWORD")
	}
	username := os.Args[1]
	password := os.Args[2]
	hash, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s:%s\n", username, hash)
}
