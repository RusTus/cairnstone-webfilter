//go:build !windows && !darwin

package main

import "errors"

var errWindows = errors.New("the agent runs on Windows and macOS only")

func install([]string) error   { return errWindows }
func uninstall([]string) error { return errWindows }
func runService() error        { return errWindows }
func watch() error             { return errWindows }
func verifyCmd([]string) error { return errWindows }
func updateFinish() error      { return errWindows }
func newScreen() screen        { return nil }
