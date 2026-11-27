package server

import (
	"testing"

	"github.com/google/uuid"

	"task-tracker/internal/tasks"
)

func TestValidatorTags(t *testing.T) {
	v := NewValidator()
	ok := func(name string, s any, want bool) {
		t.Helper()
		if err := v.Struct(s); (err == nil) != want {
			t.Errorf("%s: err=%v want ok=%v", name, err, want)
		}
	}
	base := taskInput{Title: "t", Status: "In Progress", Priority: "High"}
	ok("quoted oneof status", base, true)
	bad := base
	bad.Status = "In"
	ok("partial status", bad, false)
	bad = base
	bad.DueDate = "2026-13-01"
	ok("bad date", bad, false)
	bad = base
	bad.AssigneeID = "bob"
	ok("bad uuid", bad, false)

	ok("filter me", tasks.Filter{Assignee: "me"}, true)
	ok("filter uuid", tasks.Filter{Assignee: uuid.NewString()}, true)
	ok("filter junk", tasks.Filter{Assignee: "bob"}, false)
	ok("filter sort injection", tasks.Filter{Sort: "title; DROP TABLE"}, false)

	ok("username ok", loginInput{Username: "j.doe", Password: "x"}, true)
	ok("username short", loginInput{Username: "ab", Password: "x"}, false)
	ok("username upper", loginInput{Username: "Ab.c", Password: "x"}, false)
}
