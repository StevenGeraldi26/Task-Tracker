package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"task-tracker/internal/auth"
	"task-tracker/internal/middleware"
	"task-tracker/internal/rbac"
	"task-tracker/internal/tasks"
)

func pathID(r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, name))
	return id, err == nil
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	p := middleware.PrincipalFrom(r.Context())
	st, err := s.Tasks.Stats(r.Context(), p.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mine, err := s.Tasks.List(r.Context(), tasks.Filter{Assignee: "me", Sort: "due", Dir: "asc"}, p.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mine = slices.DeleteFunc(mine, func(t tasks.Task) bool { return t.Status == "Done" })
	if len(mine) > 8 {
		mine = mine[:8]
	}
	blocked, err := s.Tasks.List(r.Context(), tasks.Filter{Status: "Blocked", Sort: "priority"}, p.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	overdue, err := s.Tasks.List(r.Context(), tasks.Filter{Due: "overdue", Sort: "due", Dir: "asc"}, p.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	attention := append(blocked, slices.DeleteFunc(overdue, func(t tasks.Task) bool { return t.Status == "Blocked" })...)
	if len(attention) > 8 {
		attention = attention[:8]
	}
	s.page(w, r, http.StatusOK, "dashboard", s.view(r, "Dashboard", "dashboard", map[string]any{
		"Stats": st, "Mine": mine, "Attention": attention, "Pipeline": pipeline(st), "Today": time.Now(),
	}))
}

// segment is one status slice of the dashboard pipeline bar (SVG units 0-100).
type segment struct {
	Status   string
	Count    int
	X, Width float64
}

func pipeline(st tasks.Stats) []segment {
	total := 0
	for _, n := range st.ByStatus {
		total += n
	}
	out := make([]segment, 0, len(tasks.Statuses))
	x := 0.0
	for _, s := range tasks.Statuses {
		seg := segment{Status: s, Count: st.ByStatus[s], X: x}
		if total > 0 {
			seg.Width = float64(seg.Count) * 100 / float64(total)
		}
		x += seg.Width
		out = append(out, seg)
	}
	return out
}

func filterFrom(r *http.Request) tasks.Filter {
	q := r.URL.Query()
	return tasks.Filter{
		Status: q.Get("status"), Priority: q.Get("priority"), Assignee: q.Get("assignee"),
		Project: q.Get("project"), Due: q.Get("due"), Q: q.Get("q"), Sort: q.Get("sort"), Dir: q.Get("dir"),
	}
}

// listData loads tasks plus the lookup lists the filter bar needs.
func (s *Server) listData(w http.ResponseWriter, r *http.Request, f tasks.Filter) (map[string]any, bool) {
	if err := s.Validate.Struct(f); err != nil {
		http.Error(w, validationMessage(err), http.StatusBadRequest)
		return nil, false
	}
	p := middleware.PrincipalFrom(r.Context())
	list, err := s.Tasks.List(r.Context(), f, p.ID)
	if err != nil {
		s.serverError(w, r, err)
		return nil, false
	}
	users, err := s.RBAC.ActiveUsers(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return nil, false
	}
	projects, err := s.Tasks.Projects(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return nil, false
	}
	return map[string]any{"Tasks": list, "F": f, "Users": users, "Projects": projects}, true
}

func (s *Server) taskList(w http.ResponseWriter, r *http.Request) {
	d, ok := s.listData(w, r, filterFrom(r))
	if !ok {
		return
	}
	v := s.view(r, "Tasks", "tasks", d)
	if isHTMX(r) && r.Header.Get("HX-Target") == "task-table" {
		s.partial(w, r, "task_table", v)
		return
	}
	s.page(w, r, http.StatusOK, "tasks", v)
}

type column struct {
	Status string
	Tasks  []tasks.Task
}

func (s *Server) board(w http.ResponseWriter, r *http.Request) {
	f := filterFrom(r)
	f.Status = "" // columns are statuses
	d, ok := s.listData(w, r, f)
	if !ok {
		return
	}
	cols := make([]column, len(tasks.Statuses))
	for i, st := range tasks.Statuses {
		cols[i].Status = st
	}
	for _, t := range d["Tasks"].([]tasks.Task) {
		cols[slices.Index(tasks.Statuses, t.Status)].Tasks = append(cols[slices.Index(tasks.Statuses, t.Status)].Tasks, t)
	}
	d["Columns"] = cols
	v := s.view(r, "Board", "board", d)
	if isHTMX(r) && r.Header.Get("HX-Target") == "board" {
		s.partial(w, r, "board_columns", v)
		return
	}
	s.page(w, r, http.StatusOK, "board", v)
}

func (s *Server) taskDetail(w http.ResponseWriter, r *http.Request) {
	if !isHTMX(r) {
		http.Redirect(w, r, "/tasks", http.StatusSeeOther)
		return
	}
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	s.renderDetail(w, r, id)
}

func (s *Server) renderDetail(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	t, err := s.Tasks.Get(r.Context(), id)
	if err != nil {
		s.clientError(w, r, err)
		return
	}
	comments, err := s.Tasks.Comments(r.Context(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	activity, err := s.Tasks.Activity(r.Context(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.partial(w, r, "task_detail", s.view(r, "", "", map[string]any{"T": t, "Comments": comments, "Activity": activity}))
}

// ---- create / edit ---------------------------------------------------------

type taskInput struct {
	Title       string `validate:"required,max=200"`
	Description string `validate:"max=10000"`
	Status      string `validate:"required,oneof=Todo 'In Progress' 'In Review' Blocked Done"`
	Priority    string `validate:"required,oneof=Low Medium High Critical"`
	AssigneeID  string `validate:"omitempty,uuid"`
	ProjectID   string `validate:"omitempty,uuid"`
	DueDate     string `validate:"omitempty,datetime=2006-01-02"`
	Labels      string `validate:"max=500"`
}

func readTaskInput(r *http.Request) taskInput {
	return taskInput{
		Title: strings.TrimSpace(r.PostFormValue("title")), Description: strings.TrimSpace(r.PostFormValue("description")),
		Status: r.PostFormValue("status"), Priority: r.PostFormValue("priority"),
		AssigneeID: r.PostFormValue("assignee_id"), ProjectID: r.PostFormValue("project_id"),
		DueDate: r.PostFormValue("due_date"), Labels: r.PostFormValue("labels"),
	}
}

// toInput converts validated form values. Labels: comma separated, lower-cased, deduped, max 10 of 32 chars.
func (in taskInput) toInput() (tasks.Input, string) {
	out := tasks.Input{Title: in.Title, Description: in.Description, Status: in.Status, Priority: in.Priority, Labels: []string{}}
	if in.AssigneeID != "" {
		id := uuid.MustParse(in.AssigneeID)
		out.AssigneeID = &id
	}
	if in.ProjectID != "" {
		id := uuid.MustParse(in.ProjectID)
		out.ProjectID = &id
	}
	if in.DueDate != "" {
		d, _ := time.Parse("2006-01-02", in.DueDate)
		out.DueDate = &d
	}
	for _, l := range strings.Split(in.Labels, ",") {
		l = strings.ToLower(strings.TrimSpace(l))
		if l == "" || slices.Contains(out.Labels, l) {
			continue
		}
		if len(l) > 32 {
			return out, "Labels must be 32 characters or fewer."
		}
		out.Labels = append(out.Labels, l)
	}
	if len(out.Labels) > 10 {
		return out, "At most 10 labels."
	}
	return out, ""
}

func (s *Server) formData(r *http.Request, t *tasks.Task, in taskInput) (map[string]any, error) {
	users, err := s.RBAC.ActiveUsers(r.Context())
	if err != nil {
		return nil, err
	}
	projects, err := s.Tasks.Projects(r.Context())
	if err != nil {
		return nil, err
	}
	return map[string]any{"T": t, "In": in, "Users": users, "Projects": projects}, nil
}

func (s *Server) renderTaskForm(w http.ResponseWriter, r *http.Request, t *tasks.Task, in taskInput, msg string) {
	d, err := s.formData(r, t, in)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	v := s.view(r, "", "", d)
	v.Error = msg
	s.partial(w, r, "task_form", v)
}

func inputFromTask(t *tasks.Task) taskInput {
	in := taskInput{Title: t.Title, Description: t.Description, Status: t.Status, Priority: t.Priority,
		Labels: strings.Join(t.Labels, ", ")}
	if t.AssigneeID != nil {
		in.AssigneeID = t.AssigneeID.String()
	}
	if t.ProjectID != nil {
		in.ProjectID = t.ProjectID.String()
	}
	if t.DueDate != nil {
		in.DueDate = t.DueDate.Format("2006-01-02")
	}
	return in
}

func (s *Server) taskNewForm(w http.ResponseWriter, r *http.Request) {
	s.renderTaskForm(w, r, nil, taskInput{Status: "Todo", Priority: "Medium"}, "")
}

func (s *Server) taskCreate(w http.ResponseWriter, r *http.Request) {
	p := middleware.PrincipalFrom(r.Context())
	raw := readTaskInput(r)
	if err := s.Validate.Struct(raw); err != nil {
		s.renderTaskForm(w, r, nil, raw, validationMessage(err))
		return
	}
	in, msg := raw.toInput()
	if msg != "" {
		s.renderTaskForm(w, r, nil, raw, msg)
		return
	}
	if _, err := s.Tasks.Create(r.Context(), p, in); err != nil {
		if errorIsUserFacing(err) {
			s.renderTaskForm(w, r, nil, raw, userMessage(err))
			return
		}
		s.serverError(w, r, err)
		return
	}
	addTrigger(w, "taskChanged", true)
	addTrigger(w, "closeModal", true)
	hxMessage(w, "Task created.")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) taskEditForm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	t, err := s.Tasks.Get(r.Context(), id)
	if err != nil {
		s.clientError(w, r, err)
		return
	}
	if !tasks.CanEdit(middleware.PrincipalFrom(r.Context()), t) {
		s.clientError(w, r, tasks.ErrForbidden)
		return
	}
	s.renderTaskForm(w, r, t, inputFromTask(t), "")
}

func (s *Server) taskUpdate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	t, err := s.Tasks.Get(r.Context(), id)
	if err != nil {
		s.clientError(w, r, err)
		return
	}
	raw := readTaskInput(r)
	if err := s.Validate.Struct(raw); err != nil {
		s.renderTaskForm(w, r, t, raw, validationMessage(err))
		return
	}
	in, msg := raw.toInput()
	if msg != "" {
		s.renderTaskForm(w, r, t, raw, msg)
		return
	}
	if err := s.Tasks.Update(r.Context(), middleware.PrincipalFrom(r.Context()), id, in); err != nil {
		if errorIsUserFacing(err) {
			s.renderTaskForm(w, r, t, raw, userMessage(err))
			return
		}
		s.clientError(w, r, err)
		return
	}
	addTrigger(w, "taskChanged", true)
	hxMessage(w, "Task saved.")
	s.renderDetail(w, r, id)
}

type statusInput struct {
	Status string `validate:"required,oneof=Todo 'In Progress' 'In Review' Blocked Done"`
}

func (s *Server) taskStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	in := statusInput{Status: r.PostFormValue("status")}
	if !ok || s.Validate.Struct(in) != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if err := s.Tasks.SetStatus(r.Context(), middleware.PrincipalFrom(r.Context()), id, in.Status); err != nil {
		addTrigger(w, "taskChanged", true) // re-render so the select snaps back
		s.clientError(w, r, err)
		return
	}
	addTrigger(w, "taskChanged", true)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) taskArchive(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	if err := s.Tasks.Archive(r.Context(), middleware.PrincipalFrom(r.Context()), id); err != nil {
		s.clientError(w, r, err)
		return
	}
	addTrigger(w, "taskChanged", true)
	addTrigger(w, "closeDrawer", true)
	hxMessage(w, "Task archived.")
	w.WriteHeader(http.StatusNoContent)
}

type commentInput struct {
	Body string `validate:"required,max=5000"`
}

func (s *Server) taskComment(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	in := commentInput{Body: strings.TrimSpace(r.PostFormValue("body"))}
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	if err := s.Validate.Struct(in); err != nil {
		hxMessage(w, "Comment must be 1-5000 characters.")
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if err := s.Tasks.AddComment(r.Context(), middleware.PrincipalFrom(r.Context()), id, in.Body); err != nil {
		s.clientError(w, r, err)
		return
	}
	s.renderDetail(w, r, id)
}

// mentionPrefix is what can follow "@" in a mention (see tasks.ParseMentions).
var mentionPrefix = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)

// mentions returns @-suggestions as JSON for the comment box.
func (s *Server) mentions(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	if !mentionPrefix.MatchString(q) {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	const shown = 5 // fetch one extra to know whether to tell the user to keep typing
	list, err := s.Tasks.Mentionable(r.Context(), middleware.PrincipalFrom(r.Context()).ID, q, shown+1)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	more := len(list) > shown
	if more {
		list = list[:shown]
	}
	if list == nil {
		list = []tasks.Mentionable{} // "[]" rather than "null"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"users": list, "more": more})
}

// ---- notifications ----------------------------------------------------------

func (s *Server) notifications(w http.ResponseWriter, r *http.Request) {
	list, unread, err := s.Tasks.Notifications(r.Context(), middleware.PrincipalFrom(r.Context()).ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.partial(w, r, "notifications", s.view(r, "", "", map[string]any{"Items": list, "Unread": unread}))
}

// notificationOpen deletes a notification and returns its task for the detail drawer.
func (s *Server) notificationOpen(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	taskID, err := s.Tasks.OpenNotification(r.Context(), middleware.PrincipalFrom(r.Context()).ID, id)
	if err != nil {
		s.clientError(w, r, err)
		return
	}
	addTrigger(w, "notificationsChanged", true)
	s.renderDetail(w, r, taskID)
}

func (s *Server) notificationsClear(w http.ResponseWriter, r *http.Request) {
	if err := s.Tasks.ClearNotifications(r.Context(), middleware.PrincipalFrom(r.Context()).ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	addTrigger(w, "notificationsChanged", true)
	w.WriteHeader(http.StatusNoContent)
}

// ---- projects -------------------------------------------------------------

func (s *Server) projects(w http.ResponseWriter, r *http.Request) {
	s.renderProjects(w, r, http.StatusOK, "")
}

func (s *Server) renderProjects(w http.ResponseWriter, r *http.Request, status int, msg string) {
	list, err := s.Tasks.Projects(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	v := s.view(r, "Projects", "projects", map[string]any{"Projects": list})
	v.Error = msg
	s.page(w, r, status, "projects", v)
}

type projectInput struct {
	Name        string `validate:"required,max=100"`
	Description string `validate:"max=1000"`
}

func (s *Server) projectCreate(w http.ResponseWriter, r *http.Request) {
	in := projectInput{Name: strings.TrimSpace(r.PostFormValue("name")), Description: strings.TrimSpace(r.PostFormValue("description"))}
	if err := s.Validate.Struct(in); err != nil {
		s.renderProjects(w, r, http.StatusUnprocessableEntity, validationMessage(err))
		return
	}
	if err := s.Tasks.CreateProject(r.Context(), middleware.PrincipalFrom(r.Context()), in.Name, in.Description); err != nil {
		if errorIsUserFacing(err) {
			s.renderProjects(w, r, http.StatusConflict, userMessage(err))
			return
		}
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/projects", http.StatusSeeOther)
}

// errorIsUserFacing reports domain errors whose message is safe to show inline.
func errorIsUserFacing(err error) bool { return userMessage(err) != "" }

func userMessage(err error) string {
	switch {
	case errors.Is(err, tasks.ErrForbidden), errors.Is(err, rbac.ErrForbidden):
		return "You do not have permission to do that."
	case errors.Is(err, auth.ErrWeakPassword):
		return "Password " + strings.TrimPrefix(err.Error(), "weak password: ") + "."
	}
	for _, e := range []error{tasks.ErrBadReference, tasks.ErrDuplicate, tasks.ErrNotFound,
		rbac.ErrDuplicate, rbac.ErrLastAdmin, rbac.ErrSystemAdmin, rbac.ErrNotFound} {
		if errors.Is(err, e) {
			return capitalize(e.Error()) + "."
		}
	}
	return ""
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
