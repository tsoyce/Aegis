// Package deploy держит файлы установки внутри бинарника: `aegis install`
// не требует ничего, кроме самого себя.
package deploy

import _ "embed"

//go:embed aegis.toml
var Config []byte

//go:embed aegis.service
var Unit []byte

// v0.3: применение правил ботов в nginx — включается отдельно (aegis nginx-enable).
//
//go:embed aegis-nginx.path
var NginxPath []byte

//go:embed aegis-nginx.service
var NginxUnit []byte
