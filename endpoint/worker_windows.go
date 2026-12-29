package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"runtime"
	"unsafe"
)

// Run the network parser without administrator access. The small elevated
// parent has no network role and waits for this child to finish.
func restrictedWorker() error {
	admin, e := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if e != nil {
		return e
	}
	current := windows.GetCurrentProcessToken()
	identity, e := current.GetTokenUser()
	if e != nil {
		return e
	}
	system := identity.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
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
		if system {
			ok, err := current.IsRestricted()
			if err != nil || !ok {
				return errors.New("unrestricted service worker")
			}
		}
		return nil
	}
	if len(os.Args) > 1 {
		return errors.New("could not drop administrator rights")
	}
	var original, limited windows.Token
	e = windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ASSIGN_PRIMARY, &original)
	if e != nil {
		return e
	}
	defer original.Close()
	deny := windows.SIDAndAttributes{Sid: admin}
	create := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")
	// Removing Administrators alone is insufficient for a service token:
	// require a second successful DACL check against non-privileged SIDs.
	var restrict []windows.SIDAndAttributes
	var restrictPtr *windows.SIDAndAttributes
	if system {
		for _, kind := range []windows.WELL_KNOWN_SID_TYPE{windows.WinRestrictedCodeSid, windows.WinWorldSid, windows.WinBuiltinUsersSid, windows.WinAuthenticatedUserSid} {
			sid, err := windows.CreateWellKnownSid(kind)
			if err != nil {
				return err
			}
			restrict = append(restrict, windows.SIDAndAttributes{Sid: sid})
		}
		restrictPtr = &restrict[0]
	}
	const disableMaxPrivilege = 1
	ok, _, e := create.Call(uintptr(original), disableMaxPrivilege, 1, uintptr(unsafe.Pointer(&deny)), 0, 0, uintptr(len(restrict)), uintptr(unsafe.Pointer(restrictPtr)), uintptr(unsafe.Pointer(&limited)))
	runtime.KeepAlive(restrict)
	if ok == 0 {
		return fmt.Errorf("restrict privileges: %w", e)
	}
	defer limited.Close()
	medium, e := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if e != nil {
		return e
	}
	lab := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	if e = windows.SetTokenInformation(limited, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&lab)), lab.Size()); e != nil {
		return fmt.Errorf("lower integrity: %w", e)
	}
	code, e := runIsolated(limited)
	if e != nil {
		return e
	}
	os.Exit(int(code))
	return nil
}

// An administrator-only desktop can prevent process initialization after
// privileges are dropped. Give the worker its own noninteractive window
// station. Never change access permissions on the user's window station.
func runIsolated(token windows.Token) (uint32, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	u, e := token.GetTokenUser()
	if e != nil {
		return 1, e
	}
	ownerSID := u.User.Sid.String()
	if u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		ownerSID = "RC" // restricted code SID, for the second access check
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;" + ownerSID + ")S:(ML;;NW;;;ME)")
	if e != nil {
		return 1, e
	}
	// Full administrator tokens can have a default ACL containing only SYSTEM
	// and Administrators. The second SID is deny-only in our new token.
	// Limit the worker's private objects to its actual user and SYSTEM.
	acl, _, e := sd.DACL()
	if e != nil {
		return 1, e
	}
	if e = windows.SetTokenInformation(token, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&acl)), uint32(unsafe.Sizeof(acl))); e != nil {
		return 1, fmt.Errorf("set restricted default ACL: %w", e)
	}
	owner := u.User.Sid
	if e = windows.SetTokenInformation(token, windows.TokenOwner, (*byte)(unsafe.Pointer(&owner)), uint32(unsafe.Sizeof(owner))); e != nil {
		return 1, fmt.Errorf("set restricted object owner: %w", e)
	}
	attr := windows.SecurityAttributes{SecurityDescriptor: sd}
	attr.Length = uint32(unsafe.Sizeof(attr))
	ui := windows.NewLazySystemDLL("user32.dll")
	original, _, e := ui.NewProc("GetProcessWindowStation").Call()
	if original == 0 {
		return 1, e
	}
	name := "SSHDesk-" + rand.Text()
	stationName, _ := windows.UTF16PtrFromString(name)
	station, _, e := ui.NewProc("CreateWindowStationW").Call(uintptr(unsafe.Pointer(stationName)), 0, windows.GENERIC_ALL, uintptr(unsafe.Pointer(&attr)))
	if station == 0 {
		return 1, fmt.Errorf("create worker station: %w", e)
	}
	defer ui.NewProc("CloseWindowStation").Call(station)
	attach := ui.NewProc("SetProcessWindowStation")
	if ok, _, e := attach.Call(station); ok == 0 {
		return 1, fmt.Errorf("attach worker station: %w", e)
	}
	desktopName, _ := windows.UTF16PtrFromString("Worker")
	desktop, _, creationErr := ui.NewProc("CreateDesktopW").Call(uintptr(unsafe.Pointer(desktopName)), 0, 0, 0, windows.GENERIC_ALL, uintptr(unsafe.Pointer(&attr)))
	if ok, _, e := attach.Call(original); ok == 0 {
		return 1, e
	}
	if desktop == 0 {
		return 1, fmt.Errorf("create worker desktop: %w", creationErr)
	}
	defer ui.NewProc("CloseDesktop").Call(desktop)
	exe, e := os.Executable()
	if e != nil {
		return 1, e
	}
	app, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString("\"" + exe + "\" worker")
	target, _ := windows.UTF16PtrFromString(name + "\\Worker")
	si := windows.StartupInfo{Desktop: target, Flags: windows.STARTF_USESTDHANDLES,
		StdInput: windows.Handle(os.Stdin.Fd()), StdOutput: windows.Handle(os.Stdout.Fd()), StdErr: windows.Handle(os.Stderr.Fd())}
	si.Cb = uint32(unsafe.Sizeof(si))
	for _, h := range []windows.Handle{si.StdInput, si.StdOutput, si.StdErr} {
		if e := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); e != nil {
			return 1, e
		}
	}
	var proc windows.ProcessInformation
	if e := windows.CreateProcessAsUser(token, app, args, &attr, &attr, true, windows.CREATE_NO_WINDOW, nil, nil, &si, &proc); e != nil {
		return 1, fmt.Errorf("start worker: %w", e)
	}
	windows.CloseHandle(proc.Thread)
	defer windows.CloseHandle(proc.Process)
	if _, e := windows.WaitForSingleObject(proc.Process, windows.INFINITE); e != nil {
		return 1, e
	}
	var code uint32
	if e := windows.GetExitCodeProcess(proc.Process, &code); e != nil {
		return 1, e
	}
	return code, nil
}
