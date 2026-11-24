//go:build !linux && !darwin

package service

import "context"

// createAccount is unsupported: Windows runs the agent under its service SID.
func createAccount(context.Context, runner, systemAccount, string) error { return ErrUnsupported }

// createGroup is unsupported: Windows grants status reads by DACL.
func createGroup(context.Context, runner, string) error { return ErrUnsupported }

// checkAccountShape accepts any account: there is no account record.
func checkAccountShape(context.Context, runner, systemAccount, Account) error { return nil }

// accountRemoval is nil: there is no account to remove.
func accountRemoval() []Removal { return nil }
