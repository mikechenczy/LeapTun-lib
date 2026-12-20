package common

import (
	"encoding/json"
	"log"
	"os"

	"github.com/joho/godotenv"
)

var (
	Server = ""
)

const (
	Version = "v1.7"
	Website = "https://tun.mjczy.top/"
	Source  = "https://github.com/mikechenczy/LeapTun"
)

type Message struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

func init() {
	if err := godotenv.Load(); err != nil {
		log.Println("Warning: .env file not found, using system environment variables")
	}

	Server = os.Getenv("Server")
}
