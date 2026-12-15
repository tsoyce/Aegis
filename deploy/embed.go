// Package deploy держит файлы установки внутри бинарника: `aegis install`
// не требует ничего, кроме самого себя.
package deploy

import _ "embed"

//go:embed aegis.toml
var Config []byte

//go:embed aegis.service
var Unit []byte
