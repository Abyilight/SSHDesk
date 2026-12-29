package main

import (
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"syscall"
	"unsafe"
)

// The GUI is elevated to manage Windows accounts. Drop the Administrators
// SID and elevated privileges before parsing any network traffic.
func restrictedWorker() error {
	admin, e := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if e != nil {
		return e
	}
	current := windows.GetCurrentProcessToken()
	groups, e := current.GetTokenGroups()
	if e != nil {
		return e
	}
	enabled := false
	for _, g := range groups.AllGroups() {
		if g.Sid.Equals(admin) && g.Attributes&windows.SE_GROUP_ENABLED != 0 {
			enabled = true
		}
	}
	if !enabled {
		return nil
	}
	if len(os.Args) > 1 {
		return errors.New("the SSH worker could not drop administrator rights")
	}
	var original, limited windows.Token
	e = windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ASSIGN_PRIMARY, &original)
	if e != nil {
		return e
	}
	defer original.Close()
	deny := windows.SIDAndAttributes{Sid: admin}
	create := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")
	const disableMaxPrivilege = 1
	ok, _, e := create.Call(uintptr(original), disableMaxPrivilege, 1, uintptr(unsafe.Pointer(&deny)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&limited)))
	if ok == 0 {
		return fmt.Errorf("restrict privileges: %w", e)
	}
	defer limited.Close()
	// Service desktops can require their original mandatory integrity level
	// to initialize a process. Every session still loses all administrator
	// group access and privileges. Lower integrity on interactive desktops.
	var session uint32
	if e = windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); e != nil {
		return e
	}
	if session != 0 {
		medium, e := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
		if e != nil {
			return e
		}
		lab := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
		if e = windows.SetTokenInformation(limited, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&lab)), lab.Size()); e != nil {
			return fmt.Errorf("set integrity: %w", e)
		}
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	proc, e := os.StartProcess(exe, []string{exe, "worker"}, &os.ProcAttr{
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		Sys:   &syscall.SysProcAttr{Token: syscall.Token(limited), HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}})
	if e != nil {
		return fmt.Errorf("launch restricted process: %w", e)
	}
	result, e := proc.Wait()
	if e != nil {
		return e
	}
	os.Exit(result.ExitCode())
	return nil
}
