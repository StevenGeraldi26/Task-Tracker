package tasks

import (
	"testing"

	"github.com/google/uuid"

	"task-tracker/internal/rbac"
)

func TestRecordLevelRules(t *testing.T) {
	reporter, assignee, other := uuid.New(), uuid.New(), uuid.New()
	task := &Task{ReporterID: reporter, AssigneeID: &assignee}
	member := func(id uuid.UUID) *rbac.Principal {
		return &rbac.Principal{ID: id, Perms: map[string]bool{rbac.TasksUpdate: true, rbac.TasksDelete: true}}
	}
	lead := &rbac.Principal{ID: other, Perms: map[string]bool{rbac.TasksUpdate: true, rbac.TasksDelete: true, rbac.ProjectsManage: true}}
	viewer := &rbac.Principal{ID: reporter, Perms: map[string]bool{rbac.TasksRead: true}}

	if !CanEdit(member(reporter), task) || !CanEdit(member(assignee), task) {
		t.Error("reporter and assignee should edit")
	}
	if CanEdit(member(other), task) {
		t.Error("unrelated member must not edit (IDOR)")
	}
	if !CanEdit(lead, task) || !CanDelete(lead, task) {
		t.Error("projects:manage should edit and archive any task")
	}
	if CanEdit(viewer, task) {
		t.Error("reporter without tasks:update must not edit")
	}
	if CanDelete(member(assignee), task) {
		t.Error("assignee must not archive someone else's task")
	}

	me := member(other)
	if !CanSetAssignee(me, nil, &other) || !CanSetAssignee(me, &assignee, &assignee) {
		t.Error("self-assign and unchanged assignee need no tasks:assign")
	}
	if CanSetAssignee(me, nil, &assignee) {
		t.Error("assigning others needs tasks:assign")
	}
}
