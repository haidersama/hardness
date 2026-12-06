package actions

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
)

// file-permission audits (and can fix) the full 12-bit POSIX mode (07777,
// including SUID/SGID/sticky), owner, and group of a file or directory.
// Symlinks are rejected rather than followed to prevent target tampering.
func init() {
	Register("file-permission", Action{
		Detect:    filePermDetect,
		Fix:       filePermFix,
		Rollback:  filePermRollback,
		PathParam: "path",
		Params: []ParamSpec{
			{Name: "path", Required: true, Kind: KindString},
			{Name: "mode", Kind: KindString},
			{Name: "max_mode", Kind: KindString},
			{Name: "owner", Kind: KindStringList},
			{Name: "group", Kind: KindStringList},
		},
		Validate: func(phase string, p Params) error {
			if phase == "rollback" {
				return nil
			}
			_, hasMode := p["mode"]
			_, hasMax := p["max_mode"]
			if hasMode && hasMax {
				return fmt.Errorf("file-permission cannot specify both \"mode\" and \"max_mode\"")
			}
			_, hasOwner := p["owner"]
			_, hasGroup := p["group"]
			if !hasMode && !hasMax && !hasOwner && !hasGroup {
				return fmt.Errorf("file-permission requires at least one of: mode, max_mode, owner, group")
			}
			for _, field := range []string{"mode", "max_mode"} {
				if mStr, ok := p[field].(string); ok {
					m, err := strconv.ParseUint(mStr, 8, 32)
					if err != nil || m > 07777 {
						return fmt.Errorf("invalid %s %q (must be octal 0000..7777)", field, mStr)
					}
				}
			}
			return nil
		},
	})
}

func toPOSIXMode(m os.FileMode) uint32 {
	p := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		p |= 04000
	}
	if m&os.ModeSetgid != 0 {
		p |= 02000
	}
	if m&os.ModeSticky != 0 {
		p |= 01000
	}
	return p
}

func toGoFileMode(p uint32) os.FileMode {
	m := os.FileMode(p & 0777)
	if p&04000 != 0 {
		m |= os.ModeSetuid
	}
	if p&02000 != 0 {
		m |= os.ModeSetgid
	}
	if p&01000 != 0 {
		m |= os.ModeSticky
	}
	return m
}

type resolvedPrincipal struct {
	id   int
	name string
}

type filePermWant struct {
	path      string
	exactMode *uint32
	maxMode   *uint32
	owners    []resolvedPrincipal
	ownerSpec []string
	groups    []resolvedPrincipal
	groupSpec []string
}

func parseModeParam(p Params, key string) (*uint32, error) {
	val, ok := p[key]
	if !ok {
		return nil, nil
	}
	s, ok := val.(string)
	if !ok {
		return nil, fmt.Errorf("parameter %q must be a string like \"0640\"", key)
	}
	m, err := strconv.ParseUint(s, 8, 32)
	if err != nil || m > 07777 {
		return nil, fmt.Errorf("invalid %s %q: must be octal 0000..7777", key, s)
	}
	u := uint32(m)
	return &u, nil
}

func parseFilePermParams(p Params) (filePermWant, error) {
	var w filePermWant
	path, err := p.String("path")
	if err != nil {
		return w, err
	}
	w.path = path

	w.exactMode, err = parseModeParam(p, "mode")
	if err != nil {
		return w, err
	}
	w.maxMode, err = parseModeParam(p, "max_mode")
	if err != nil {
		return w, err
	}
	if w.exactMode != nil && w.maxMode != nil {
		return w, fmt.Errorf("cannot specify both \"mode\" and \"max_mode\"")
	}

	ownerList, err := p.StringListOr("owner")
	if err != nil {
		return w, err
	}
	w.ownerSpec = ownerList
	for _, name := range ownerList {
		if uid, err := resolveUID(name); err == nil {
			w.owners = append(w.owners, resolvedPrincipal{id: uid, name: name})
		}
	}
	if len(ownerList) > 0 && len(w.owners) == 0 {
		return w, fmt.Errorf("none of the configured owners %v exist on this system", ownerList)
	}

	groupList, err := p.StringListOr("group")
	if err != nil {
		return w, err
	}
	w.groupSpec = groupList
	for _, name := range groupList {
		if gid, err := resolveGID(name); err == nil {
			w.groups = append(w.groups, resolvedPrincipal{id: gid, name: name})
		}
	}
	if len(groupList) > 0 && len(w.groups) == 0 {
		return w, fmt.Errorf("none of the configured groups %v exist on this system", groupList)
	}

	if w.exactMode == nil && w.maxMode == nil && len(w.ownerSpec) == 0 && len(w.groupSpec) == 0 {
		return w, fmt.Errorf("file-permission requires at least one of: mode, max_mode, owner, group")
	}
	return w, nil
}

func resolveUID(s string) (int, error) {
	if n, err := strconv.Atoi(s); err == nil {
		return n, nil
	}
	u, err := user.Lookup(s)
	if err != nil {
		return 0, fmt.Errorf("unknown user %q: %w", s, err)
	}
	return strconv.Atoi(u.Uid)
}

func resolveGID(s string) (int, error) {
	if n, err := strconv.Atoi(s); err == nil {
		return n, nil
	}
	g, err := user.LookupGroup(s)
	if err != nil {
		return 0, fmt.Errorf("unknown group %q: %w", s, err)
	}
	return strconv.Atoi(g.Gid)
}

func containsPrincipal(list []resolvedPrincipal, id int) bool {
	for _, item := range list {
		if item.id == id {
			return true
		}
	}
	return false
}

func filePermDetect(p Params) DetectResult {
	w, err := parseFilePermParams(p)
	if err != nil {
		return DetectResult{Status: StatusError, Message: err.Error()}
	}
	uid, gid, mode, err := statOwnerGroup(w.path)
	if err != nil {
		if os.IsNotExist(err) {
			return ResolveMissing(p, "error", fmt.Sprintf("%s does not exist", w.path), fmt.Sprintf("%s: file not found", w.path))
		}
		return DetectResult{Status: StatusError, Message: err.Error()}
	}

	var problems []string
	if w.exactMode != nil && mode != *w.exactMode {
		problems = append(problems, fmt.Sprintf("mode is %04o, expected %04o", mode, *w.exactMode))
	}
	if w.maxMode != nil && (mode&^*w.maxMode) != 0 {
		problems = append(problems, fmt.Sprintf("mode is %04o, exceeds max %04o", mode, *w.maxMode))
	}
	if len(w.owners) > 0 && !containsPrincipal(w.owners, uid) {
		problems = append(problems, fmt.Sprintf("owner uid is %d, expected one of %v", uid, w.ownerSpec))
	}
	if len(w.groups) > 0 && !containsPrincipal(w.groups, gid) {
		problems = append(problems, fmt.Sprintf("group gid is %d, expected one of %v", gid, w.groupSpec))
	}

	if len(problems) == 0 {
		detail := fmt.Sprintf("%s mode=%04o uid=%d gid=%d", w.path, mode, uid, gid)
		return DetectResult{Status: StatusPass, Message: "permissions correct", Detail: detail}
	}
	msg := strings.Join(problems, "; ")
	return DetectResult{Status: StatusFail, Message: msg, Detail: fmt.Sprintf("%s: %s", w.path, msg)}
}

func filePermFix(p Params, dryRun bool) FixResult {
	w, err := parseFilePermParams(p)
	if err != nil {
		return FixResult{Message: err.Error()}
	}
	prevUID, prevGID, prevMode, err := statOwnerGroup(w.path)
	if err != nil {
		return FixResult{Message: err.Error()}
	}

	var targetMode *uint32
	if w.exactMode != nil && prevMode != *w.exactMode {
		m := *w.exactMode
		targetMode = &m
	} else if w.maxMode != nil && (prevMode&^*w.maxMode) != 0 {
		m := prevMode & *w.maxMode
		targetMode = &m
	}

	needUID := len(w.owners) > 0 && !containsPrincipal(w.owners, prevUID)
	needGID := len(w.groups) > 0 && !containsPrincipal(w.groups, prevGID)

	if targetMode == nil && !needUID && !needGID {
		return FixResult{Changed: false, NoOp: true, Message: "already compliant"}
	}

	if dryRun {
		return FixResult{Changed: true, Message: fmt.Sprintf("would update permissions on %s", w.path)}
	}

	chmodApplied := false
	if targetMode != nil {
		if err := os.Chmod(w.path, toGoFileMode(*targetMode)); err != nil {
			return FixResult{Message: fmt.Sprintf("chmod %s: %v", w.path, err)}
		}
		chmodApplied = true
	}
	if needUID || needGID {
		uid, gid := prevUID, prevGID
		if needUID {
			uid = w.owners[0].id
		}
		if needGID {
			gid = w.groups[0].id
		}
		if err := os.Chown(w.path, uid, gid); err != nil {
			if chmodApplied {
				_ = os.Chmod(w.path, toGoFileMode(prevMode))
			}
			return FixResult{Message: fmt.Sprintf("chown %s: %v", w.path, err)}
		}
	}

	afterUID, afterGID, afterMode, statErr := statOwnerGroup(w.path)
	if statErr != nil {
		afterUID, afterGID, afterMode = prevUID, prevGID, prevMode
		if targetMode != nil {
			afterMode = *targetMode
		}
	}

	return FixResult{
		Changed: true,
		Message: fmt.Sprintf("updated permissions on %s", w.path),
		Backup: &Backup{
			ActionType: "file-permission",
			Data: map[string]interface{}{
				"path":       w.path,
				"mode":       fmt.Sprintf("%04o", prevMode),
				"uid":        prevUID,
				"gid":        prevGID,
				"after_mode": fmt.Sprintf("%04o", afterMode),
				"after_uid":  afterUID,
				"after_gid":  afterGID,
			},
		},
	}
}

func filePermRollback(p Params, b Backup, force bool) error {
	path, _ := b.Data["path"].(string)
	modeStr, _ := b.Data["mode"].(string)
	if path == "" || modeStr == "" {
		return fmt.Errorf("rollback data incomplete")
	}
	m, err := strconv.ParseUint(modeStr, 8, 32)
	if err != nil || m > 07777 {
		return fmt.Errorf("invalid stored mode %q: %v", modeStr, err)
	}

	curUID, curGID, curMode, err := statOwnerGroup(path)
	if err != nil {
		return fmt.Errorf("inspecting %s before rollback: %w", path, err)
	}

	if !force {
		if afterModeStr, ok := b.Data["after_mode"].(string); ok && afterModeStr != "" {
			if afterMode, err := strconv.ParseUint(afterModeStr, 8, 32); err == nil && curMode != uint32(afterMode) {
				return fmt.Errorf("refusing to roll back (%s mode changed from %04o to %04o after fix); re-run with --force to overwrite", path, afterMode, curMode)
			}
		}
		if aUID, ok := toInt(b.Data["after_uid"]); ok && curUID != aUID {
			return fmt.Errorf("refusing to roll back (%s owner changed after fix); re-run with --force to overwrite", path)
		}
		if aGID, ok := toInt(b.Data["after_gid"]); ok && curGID != aGID {
			return fmt.Errorf("refusing to roll back (%s group changed after fix); re-run with --force to overwrite", path)
		}
	}

	if err := os.Chmod(path, toGoFileMode(uint32(m))); err != nil {
		return fmt.Errorf("restoring mode on %s: %w", path, err)
	}
	uid, uOk := toInt(b.Data["uid"])
	gid, gOk := toInt(b.Data["gid"])
	if uOk && gOk && (curUID != uid || curGID != gid) {
		if err := os.Chown(path, uid, gid); err != nil {
			return fmt.Errorf("restoring owner on %s: %w", path, err)
		}
	}
	return nil
}

// toInt handles the fact that JSON round-tripping turns ints into
// float64, while a freshly-created Backup (same process, no serialize)
// carries a plain int.
func toInt(v interface{}) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case float64:
		return int(n), true
	default:
		return 0, false
	}
}
