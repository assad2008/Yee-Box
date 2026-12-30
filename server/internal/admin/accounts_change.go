package admin

import (
	"fmt"
	"strings"
	"time"

	"yeebox/server/internal/policy"
)

func (s *Server) buildAccountMutation(actor Account, cr *changeRequest, current *policy.Policy, now time.Time) (*accountMutation, error) {
	mut := &accountMutation{AccountID: cr.AccountID}
	switch cr.Type {
	case "account.create":
		if cr.Account == nil {
			return nil, fmt.Errorf("account payload is required")
		}
		mut.Kind = "create"
		in := cr.Account
		if in.Username == nil || strings.TrimSpace(*in.Username) == "" {
			return nil, fmt.Errorf("account.username: required")
		}
		if in.Role == nil || *in.Role == "" {
			return nil, fmt.Errorf("account.role: required")
		}
		mut.Username = *in.Username
		mut.Role = *in.Role
		mut.Input = in
		if _, dup := s.accounts.GetByUsername(mut.Username); dup {
			return nil, fmt.Errorf("username %q already exists", mut.Username)
		}
		acc := Account{Username: *in.Username, Role: *in.Role, DisplayName: *in.Username}
		if in.DisplayName != nil {
			acc.DisplayName = *in.DisplayName
		}
		if in.Groups != nil {
			acc.Groups = append([]string{}, (*in.Groups)...)
		}
		if err := validateAccountFields(&acc); err != nil {
			return nil, err
		}
		if err := s.validateAccountGroups(acc.Groups, current); err != nil {
			return nil, err
		}
	case "account.update":
		mut.Kind = "update"
		cur, ok := s.accounts.Get(cr.AccountID)
		if !ok {
			return nil, fmt.Errorf("account not found")
		}
		if cr.Account == nil {
			return nil, fmt.Errorf("account payload is required")
		}
		mut.Input = cr.Account
		next := cur
		if cr.Account.DisplayName != nil {
			next.DisplayName = *cr.Account.DisplayName
		}
		if cr.Account.Role != nil {
			next.Role = *cr.Account.Role
		}
		if cr.Account.Groups != nil {
			next.Groups = append([]string{}, (*cr.Account.Groups)...)
		}
		if cr.Account.Username != nil && *cr.Account.Username != cur.Username {
			return nil, fmt.Errorf("account.username: cannot be changed")
		}
		if err := validateAccountFields(&next); err != nil {
			return nil, err
		}
		if err := s.validateAccountGroups(next.Groups, current); err != nil {
			return nil, err
		}
		if cur.IsActiveSystemAdmin() && !next.IsActiveSystemAdmin() && s.accounts.ActiveSystemAdminCount() <= 1 {
			return nil, fmt.Errorf("cannot remove the last active system administrator")
		}
	case "account.disable":
		mut.Kind = "disable"
		cur, ok := s.accounts.Get(cr.AccountID)
		if !ok {
			return nil, fmt.Errorf("account not found")
		}
		if cur.IsActiveSystemAdmin() && s.accounts.ActiveSystemAdminCount() <= 1 {
			return nil, fmt.Errorf("cannot disable the last active system administrator")
		}
	case "account.enable":
		mut.Kind = "enable"
		if _, ok := s.accounts.Get(cr.AccountID); !ok {
			return nil, fmt.Errorf("account not found")
		}
	case "account.unlock":
		mut.Kind = "unlock"
		if _, ok := s.accounts.Get(cr.AccountID); !ok {
			return nil, fmt.Errorf("account not found")
		}
	case "account.issue-activation":
		mut.Kind = "issue_activation"
		cur, ok := s.accounts.Get(cr.AccountID)
		if !ok {
			return nil, fmt.Errorf("account not found")
		}
		if cur.IsActiveSystemAdmin() && s.accounts.ActiveSystemAdminCount() <= 1 {
			return nil, fmt.Errorf("cannot reset the last active system administrator")
		}
	case "account.delete":
		mut.Kind = "delete"
		if cr.AccountID == actor.ID {
			return nil, fmt.Errorf("cannot delete the current account")
		}
		cur, ok := s.accounts.Get(cr.AccountID)
		if !ok {
			return nil, fmt.Errorf("account not found")
		}
		if cur.IsActiveSystemAdmin() && s.accounts.ActiveSystemAdminCount() <= 1 {
			return nil, fmt.Errorf("cannot delete the last active system administrator")
		}
	default:
		return nil, fmt.Errorf("unsupported account change")
	}
	return mut, nil
}

func (s *Server) validateAccountGroups(groups []string, p *policy.Policy) error {
	for _, g := range groups {
		if p.GroupByID(g) == nil {
			return fmt.Errorf("group %q not found", g)
		}
	}
	return nil
}

// applyAccountMutation performs the account change and returns one-time
// secrets (activation code) and the number of revoked sessions.
func (s *Server) applyAccountMutation(actor Account, mut *accountMutation, now time.Time) (map[string]any, int, error) {
	if mut == nil {
		return nil, 0, nil
	}
	secrets := map[string]any{}
	revoked := 0
	switch mut.Kind {
	case "create":
		in := mut.Input
		acc := Account{Username: *in.Username, Role: *in.Role}
		if in.DisplayName != nil {
			acc.DisplayName = *in.DisplayName
		}
		if in.Groups != nil {
			acc.Groups = append([]string{}, (*in.Groups)...)
		}
		created, err := s.accounts.Create(acc, "")
		if err != nil {
			return nil, 0, err
		}
		code, updated, err := s.accounts.IssueActivation(created.ID, now)
		if err != nil {
			return nil, 0, err
		}
		secrets["username"] = created.Username
		secrets["activationCode"] = code
		secrets["activationExpiresAt"] = updated.ActivationExpiresAt
	case "update":
		cur, ok := s.accounts.Get(mut.AccountID)
		if !ok {
			return nil, 0, fmt.Errorf("account not found")
		}
		next := cur
		in := mut.Input
		if in.DisplayName != nil {
			next.DisplayName = *in.DisplayName
		}
		if in.Role != nil {
			next.Role = *in.Role
		}
		if in.Groups != nil {
			next.Groups = append([]string{}, (*in.Groups)...)
		}
		if cur.Role != next.Role || !equalStrings(cur.Groups, next.Groups) {
			revoked += len(s.sessions.RevokeAccount(cur.ID, ""))
		}
		if _, err := s.accounts.Update(next, actor.ID); err != nil {
			return nil, 0, err
		}
	case "disable":
		cur, ok := s.accounts.Get(mut.AccountID)
		if !ok {
			return nil, 0, fmt.Errorf("account not found")
		}
		next := cur
		next.Disabled = true
		if _, err := s.accounts.Update(next, actor.ID); err != nil {
			return nil, 0, err
		}
		revoked += len(s.sessions.RevokeAccount(cur.ID, ""))
	case "enable":
		cur, ok := s.accounts.Get(mut.AccountID)
		if !ok {
			return nil, 0, fmt.Errorf("account not found")
		}
		next := cur
		next.Disabled = false
		if _, err := s.accounts.Update(next, actor.ID); err != nil {
			return nil, 0, err
		}
	case "unlock":
		if _, err := s.accounts.Unlock(mut.AccountID); err != nil {
			return nil, 0, err
		}
	case "issue_activation":
		cur, ok := s.accounts.Get(mut.AccountID)
		if !ok {
			return nil, 0, fmt.Errorf("account not found")
		}
		code, updated, err := s.accounts.IssueActivation(cur.ID, now)
		if err != nil {
			return nil, 0, err
		}
		revoked += len(s.sessions.RevokeAccount(cur.ID, ""))
		secrets["username"] = cur.Username
		secrets["activationCode"] = code
		secrets["activationExpiresAt"] = updated.ActivationExpiresAt
	case "delete":
		cur, ok := s.accounts.Get(mut.AccountID)
		if !ok {
			return nil, 0, fmt.Errorf("account not found")
		}
		if err := s.accounts.Delete(cur.ID); err != nil {
			return nil, 0, err
		}
		revoked += len(s.sessions.RevokeAccount(cur.ID, ""))
	default:
		return nil, 0, fmt.Errorf("unknown account mutation %q", mut.Kind)
	}
	return secrets, revoked, nil
}
