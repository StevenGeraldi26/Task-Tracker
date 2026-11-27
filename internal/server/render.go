package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"

	"task-tracker/internal/rbac"
	"task-tracker/internal/tasks"
)

// Renderer parses each page together with the shared layout and partials.
type Renderer struct {
	base  *template.Template
	pages map[string]*template.Template
}

var funcs = template.FuncMap{
	// tone maps a status to the CSS custom-property class in web/styles/input.css.
	"tone": func(s string) string {
		return map[string]string{"Todo": "tone-todo", "In Progress": "tone-progress", "In Review": "tone-review",
			"Blocked": "tone-blocked", "Done": "tone-done"}[s]
	},
	"priorityClass": func(s string) string {
		return map[string]string{"Low": "badge-ghost", "Medium": "badge-ghost", "High": "badge-warning badge-soft",
			"Critical": "badge-error"}[s]
	},
	"initials": func(v any) string {
		name, _ := v.(string)
		if p, ok := v.(*string); ok && p != nil {
			name = *p
		}
		var out []rune
		for _, w := range strings.Fields(name) {
			out = append(out, unicode.ToUpper([]rune(w)[0]))
			if len(out) == 2 {
				break
			}
		}
		return string(out)
	},
	"date": func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.Format("Jan 2, 2006")
	},
	"dateInput": func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.Format("2006-01-02")
	},
	"ts":        func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") },
	"canEdit":   func(p *rbac.Principal, t any) bool { return tasks.CanEdit(p, asTask(t)) },
	"canDelete": func(p *rbac.Principal, t any) bool { return tasks.CanDelete(p, asTask(t)) },
	"mentions":  highlightMentions,
	"dict": func(kv ...any) map[string]any {
		m := make(map[string]any, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	},
}

// mentionHTMLRe matches @username in already-escaped text; same rule as tasks.ParseMentions,
// but the name must end in a letter or digit so "@ann." doesn't bold the full stop.
var mentionHTMLRe = regexp.MustCompile(`(^|[^A-Za-z0-9_.@])@([A-Za-z0-9][A-Za-z0-9._-]{1,30}[A-Za-z0-9])`)

// highlightMentions escapes a comment and then wraps each @username in bold blue.
// Escaping first is what keeps it safe: the regex can only add our own tag around [A-Za-z0-9._-].
func highlightMentions(body string) template.HTML {
	esc := template.HTMLEscapeString(body)
	return template.HTML(mentionHTMLRe.ReplaceAllString(esc, `$1<strong class="font-semibold text-info">@$2</strong>`))
}

// asTask lets templates pass a task from a range (value) or a detail view (pointer).
func asTask(t any) *tasks.Task {
	switch v := t.(type) {
	case *tasks.Task:
		return v
	case tasks.Task:
		return &v
	}
	return &tasks.Task{}
}

func NewRenderer(fsys fs.FS) (*Renderer, error) {
	// asset appends a content hash so browsers refetch static files after each deploy.
	statics, err := fs.Glob(fsys, "static/*")
	if err != nil {
		return nil, err
	}
	urls := map[string]string{}
	for _, f := range statics {
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		urls[path.Base(f)] = "/" + f + "?v=" + hex.EncodeToString(sum[:6])
	}
	asset := func(name string) (string, error) {
		if u, ok := urls[name]; ok {
			return u, nil
		}
		return "", fs.ErrNotExist
	}
	base, err := template.New("").Funcs(funcs).Funcs(template.FuncMap{"asset": asset}).
		ParseFS(fsys, "templates/layout.html", "templates/partials/*.html")
	if err != nil {
		return nil, err
	}
	files, err := fs.Glob(fsys, "templates/pages/*.html")
	if err != nil {
		return nil, err
	}
	r := &Renderer{base: base, pages: map[string]*template.Template{}}
	for _, f := range files {
		t, err := template.Must(base.Clone()).ParseFS(fsys, f)
		if err != nil {
			return nil, err
		}
		r.pages[strings.TrimSuffix(path.Base(f), ".html")] = t
	}
	return r, nil
}

// Page renders a full page. Output is buffered so a template error becomes a clean 500.
func (v *Renderer) Page(w http.ResponseWriter, status int, name string, data any) error {
	t, ok := v.pages[name]
	if !ok {
		return fs.ErrNotExist
	}
	return write(w, status, t, name+".html", data)
}

// Partial renders a named fragment for HTMX swaps.
func (v *Renderer) Partial(w http.ResponseWriter, status int, name string, data any) error {
	return write(w, status, v.base, name, data)
}

func write(w http.ResponseWriter, status int, t *template.Template, name string, data any) error {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, err := buf.WriteTo(w)
	return err
}
