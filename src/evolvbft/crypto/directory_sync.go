package crypto

import "evolvbft/internal/durable"

func syncDirectory(path string) error {
	return durable.SyncDirectory(path)
}
