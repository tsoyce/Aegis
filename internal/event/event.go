// Package event описывает единицу наблюдения: одно действие гостя,
// прочитанное датчиком из лога.
package event

import (
	"net/netip"
	"time"
)

// Source — откуда пришло событие.
type Source string

const (
	SourceSSH Source = "ssh"
	SourceWeb Source = "web"
	SourceApp Source = "app" // сообщили сами сайты по API (вход, регистрация)
)

// Kind — что произошло.
type Kind string

const (
	// SSH
	SSHFail        Kind = "ssh_fail"         // неверный пароль у существующего пользователя
	SSHInvalidUser Kind = "ssh_invalid_user" // несуществующий пользователь
	SSHAccepted    Kind = "ssh_accepted"     // успешный вход
	SSHPreauth     Kind = "ssh_preauth"      // отвалился до входа (скан, перебор ключей)

	// Веб
	WebHit Kind = "web_hit"

	// От сайтов по API
	AppLoginFail Kind = "login_fail"
	AppLoginOK   Kind = "login_ok"
	AppSignup    Kind = "signup"
	AppSignupBot Kind = "signup_bot" // сайт сам распознал бота на регистрации
	AppReset     Kind = "reset"
	AppBlocked   Kind = "blocked" // сайт закрыл адрес своим правилом
)

// AppKinds — виды, которые принимает POST /v1/events.
var AppKinds = map[Kind]bool{AppLoginFail: true, AppLoginOK: true, AppSignup: true, AppSignupBot: true, AppReset: true, AppBlocked: true}

// Event — нормализованное событие любого датчика.
type Event struct {
	Time   time.Time
	Source Source
	Kind   Kind
	IP     netip.Addr

	// SSH
	User   string
	Method string // password | publickey | keyboard-interactive
	Key    string // отпечаток ключа SHA256:… при входе по ключу

	// Веб
	Site   string
	Verb   string // HTTP-метод
	Path   string
	Status int
	UA     string
	Bytes  int64
}
