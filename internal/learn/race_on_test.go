//go:build race

package learn

// raceOn — тесты под -race в разы медленнее: бюджет там не меряем.
const raceOn = true
