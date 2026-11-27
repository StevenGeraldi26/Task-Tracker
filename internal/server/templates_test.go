package server

import (
	"io"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"task-tracker/internal/audit"
	"task-tracker/internal/rbac"
	"task-tracker/internal/tasks"
	"task-tracker/web"
)

// sample builds view data covering every page and partial.
func sample() (View, map[string]map[string]any) {
	admin := &rbac.Principal{ID: uuid.New(), Username: "admin", Active: true, IsAdmin: true, Perms: map[string]bool{}}
	due := time.Now().AddDate(0, 0, -1)
	pname, aname := "Website", "Ann <script>"
	aid := uuid.New()
	task := tasks.Task{ID: uuid.New(), Title: "Fix <b>login</b>", Description: "line1\nline2", Status: "Blocked",
		Priority: "Critical", AssigneeID: &aid, AssigneeName: &aname, ReporterID: admin.ID, ReporterName: "admin",
		ProjectName: &pname, DueDate: &due, Labels: []string{"bug"}, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	users := []rbac.UserRow{{ID: aid, Username: "ann", FullName: "Ann", IsActive: true, RoleIDs: map[uuid.UUID]bool{}}}
	roles := []rbac.Role{{ID: uuid.New(), Name: "Administrator", SystemAdmin: true}, {ID: uuid.New(), Name: "Member"}}
	perms := []rbac.Permission{{ID: uuid.New(), Code: "tasks:read"}}
	projects := []tasks.Project{{ID: uuid.New(), Name: pname}}
	cols := []column{{Status: "Blocked", Tasks: []tasks.Task{task}}, {Status: "Done"}}
	f := tasks.Filter{Q: "x", Status: "Blocked"}
	v := View{User: admin, CSRFToken: "tok", Statuses: tasks.Statuses, Priorities: tasks.Priorities}
	data := map[string]map[string]any{
		"login":    {"Username": "bob"},
		"password": {"MinLength": 12},
		"dashboard": {"Stats": tasks.Stats{ByStatus: map[string]int{"Done": 3, "Blocked": 1}, Overdue: 1, Mine: 1},
			"Mine": []tasks.Task{task}, "Attention": []tasks.Task{task}, "Today": time.Now(),
			"Pipeline": pipeline(tasks.Stats{ByStatus: map[string]int{"Done": 3, "Blocked": 1}})},
		"tasks":       {"Tasks": []tasks.Task{task}, "F": f, "Users": users, "Projects": projects},
		"board":       {"Tasks": []tasks.Task{task}, "F": f, "Users": users, "Projects": projects, "Columns": cols},
		"projects":    {"Projects": projects},
		"admin_users": {"Users": users, "Roles": roles, "Tab": "users", "MinLength": 12},
		"admin_roles": {"Roles": roles, "Perms": perms, "Matrix": map[uuid.UUID]map[uuid.UUID]bool{}, "Tab": "roles"},
		// partials
		"task_detail": {"T": &task, "Comments": []tasks.Comment{{AuthorName: "ann", Body: "<img src=x onerror=alert(1)>"}},
			"Activity": []audit.Activity{{Action: "updated", ActorName: "ann", Changes: []audit.Change{{Field: "status", From: "Todo", To: "Done"}}}}},
		"task_form":     {"T": &task, "In": taskInput{Title: "t", Status: "Todo", Priority: "Low"}, "Users": users, "Projects": projects},
		"task_table":    {"Tasks": []tasks.Task{task}},
		"board_columns": {"Columns": cols},
		"user_row":      {"U": users[0], "Roles": roles, "TempPassword": "Temp123Abc"},
		"notifications": {"Unread": 12, "Items": []tasks.Notification{
			{Kind: "assigned", ActorName: "Ann <b>", TaskTitle: "Fix <i>it</i>", CreatedAt: time.Now()},
			{Kind: "mentioned", ActorName: "Bob", TaskTitle: "Other", CreatedAt: time.Now()}}},
	}
	return v, data
}

func renderAll(t *testing.T) string {
	t.Helper()
	r, err := NewView()
	if err != nil {
		t.Fatal(err)
	}
	base, data := sample()
	var all strings.Builder
	for name, d := range data {
		v := base
		v.D = d
		v.Nav = name
		w := httptest.NewRecorder()
		if _, isPage := r.pages[name]; isPage {
			err = r.Page(w, 200, name, v)
		} else {
			err = r.Partial(w, 200, name, v)
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		all.WriteString(w.Body.String())
	}
	for name := range r.pages {
		if data[name] == nil {
			t.Errorf("page %s has no sample data in this test", name)
		}
	}
	return all.String()
}

func TestTemplatesRenderAndEscape(t *testing.T) {
	out := renderAll(t)
	for _, bad := range []string{"<script>", "<b>login</b>", "<img src=x"} {
		if strings.Contains(out, bad) {
			t.Errorf("unescaped user content %q in output", bad)
		}
	}
	if !strings.Contains(out, `X-CSRF-Token`) {
		t.Error("hx-headers CSRF token missing from layout")
	}
	if strings.Contains(out, "<no value>") {
		t.Error("template printed <no value>")
	}
}

// TestTemplateClassesExist fails when a template uses a class missing from the compiled
// app.css, i.e. someone forgot to re-run the Tailwind CLI (README "Rebuilding CSS").
func TestTemplateClassesExist(t *testing.T) {
	out := renderAll(t)
	f, err := web.FS.Open("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css, _ := io.ReadAll(f)
	// CSS escapes a leading digit as a hex code point: ".\32 xl\:grid" is "2xl:grid".
	css = regexp.MustCompile(`\\3([0-9]) `).ReplaceAll(css, []byte("$1"))
	defined := map[string]bool{}
	for _, m := range regexp.MustCompile(`\.((?:[a-zA-Z0-9_-]|\\.)+)`).FindAllStringSubmatch(string(css), -1) {
		defined[strings.ReplaceAll(m[1], `\`, "")] = true
	}
	for _, m := range regexp.MustCompile(`class="([^"]*)"`).FindAllStringSubmatch(out, -1) {
		for _, c := range strings.Fields(m[1]) {
			if !defined[c] {
				t.Errorf("class %q is used but not defined in app.css", c)
				defined[c] = true // report once
			}
		}
	}
}
