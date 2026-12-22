package LeapTun

import (
	"LeapTun/common"
	"embed"
	"os"

	"github.com/joho/godotenv"
)

//go:embed .env
var envFile embed.FS

func init() {
	data, err := envFile.ReadFile(".env")
	if err != nil {
		return
	}

	envMap, err := godotenv.Unmarshal(string(data))
	if err != nil {
		return
	}

	for key, value := range envMap {
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, value)
		}
	}

	common.Server = os.Getenv("leaptun_server")
}
