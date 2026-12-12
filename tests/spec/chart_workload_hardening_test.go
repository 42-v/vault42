// Restricted-PSS gate over every workload the chart renders.
//
// This file used to check one pod. The frontend was the image that ran as root
// on a writable root filesystem while every other image was distroless and
// nonroot, it was fixed, and a test was written to hold the fix. It held that
// fix and nothing else: at the same time honeypot-postgres had no
// securityContext at all, postgres ran as root, mailpit ran unconfined off a
// floating tag, and redis named a group its process is not in. Four findings an
// audit had to find by hand, in workloads a one-workload test could not see.
//
// So the shape changed. Every workload in the rendered output of every shipped
// values profile is enumerated and checked against the Kubernetes Pod Security
// Standards "restricted" profile, so the next component added to this chart
// fails CI unless it arrives confined. Failures name the values file, the
// workload and the property, because "the chart is not hardened" is not
// something anyone can act on.
//
// The tests are read-only. They never write to the source tree.
package spec_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// The chart half: rendered manifests
// ---------------------------------------------------------------------------

// valuesProfiles are the value files a `helm template` has to be run with to see
// everything this chart can render. The empty string is the chart's own
// defaults, which is the profile an operator gets by typing nothing.
var valuesProfiles = []string{
	"",
	"values-dev.yaml",
	"values-local.yaml",
	"values-embedded.yaml",
	"values-honeypot.yaml",
	"values-bridge.yaml",
}

// workloadKinds are the kinds that carry a pod template. A kind missing from
// here is a kind this gate does not see, which is why it is checked against the
// rendered output rather than assumed: workloadsIn fails on a document that
// holds a pod template under a kind not named here.
var workloadKinds = map[string]bool{
	"Deployment":  true,
	"StatefulSet": true,
	"DaemonSet":   true,
	"ReplicaSet":  true,
	"Job":         true,
	"CronJob":     true,
}

// workload is one pod template pulled out of a rendered manifest, with enough
// identity attached to name it in a failure.
type workload struct {
	profile string
	kind    string
	name    string
	spec    map[string]any // .spec.template.spec
}

func (w workload) String() string {
	return fmt.Sprintf("%s: %s/%s", profileName(w.profile), w.kind, w.name)
}

// TestEveryRenderedWorkloadRunsAsNonRoot is the pod-level half of the profile.
//
// runAsNonRoot alone is not enough. The kubelet honors it by refusing to start
// an image whose user resolves to 0, so an image with a nonroot USER passes it
// while still running as whatever uid that image chose. The uid and gid have to
// be named for the pod to be reproducible, and fsGroup has to match the gid or
// the process cannot write the volume mounted for it -- which is exactly how
// this chart came to carry fsGroup 999 against an image that is uid/gid 70.
func TestEveryRenderedWorkloadRunsAsNonRoot(t *testing.T) {
	for _, w := range renderedWorkloads(t) {
		sc := mapAt(w.spec, "securityContext")
		if sc == nil {
			t.Errorf("%s has no pod securityContext. It runs as whatever user its "+
				"image declares, with no seccomp profile, and cannot be admitted to a "+
				"namespace enforcing the restricted Pod Security Standards profile.", w)
			continue
		}

		if sc["runAsNonRoot"] != true {
			t.Errorf("%s does not set runAsNonRoot: true. The kubelet will start the "+
				"pod even where the image resolves to uid 0.", w)
		}
		for _, key := range []string{"runAsUser", "runAsGroup"} {
			id, ok := intAt(sc, key)
			switch {
			case !ok:
				t.Errorf("%s does not set %s. Without it the pod runs as whatever the "+
					"image happens to declare, and a rebuilt image changes that silently.", w, key)
			case id == 0:
				t.Errorf("%s sets %s: 0, which is root.", w, key)
			}
		}
		if gid, ok := intAt(sc, "runAsGroup"); ok {
			fsGroup, set := intAt(sc, "fsGroup")
			switch {
			case !set:
				t.Errorf("%s sets runAsGroup: %d but no fsGroup. Any volume it mounts "+
					"stays owned by the group the volume was created with.", w, gid)
			case fsGroup != gid:
				t.Errorf("%s sets runAsGroup: %d and fsGroup: %d. The process is not in "+
					"the group that owns its volumes, so writes to them fail at runtime "+
					"with an error that reads like a broken volume.", w, gid, fsGroup)
			}
		}
		if got := seccompType(sc); got != "RuntimeDefault" {
			t.Errorf("%s has pod seccompProfile.type = %q, want %q. Unconfined means "+
				"every syscall in the kernel is reachable from the container.",
				w, got, "RuntimeDefault")
		}
	}
}

// TestEveryRenderedContainerIsConfined is the container-level half.
//
// Each property is checked at its effective value: a container securityContext
// overrides the pod one, so a pod that looks right with a container quietly
// relaxing it is the case this has to catch.
func TestEveryRenderedContainerIsConfined(t *testing.T) {
	for _, w := range renderedWorkloads(t) {
		pod := mapAt(w.spec, "securityContext")
		for _, c := range containersOf(t, w) {
			sc := mapAt(c.spec, "securityContext")
			if sc == nil {
				t.Errorf("%s container %q has no securityContext.", w, c.name)
				continue
			}

			if effective(sc, pod, "allowPrivilegeEscalation") != false {
				t.Errorf("%s container %q does not resolve allowPrivilegeEscalation to "+
					"false. A setuid binary anywhere in the image regains what runAsUser "+
					"dropped.", w, c.name)
			}
			if effective(sc, pod, "privileged") == true {
				t.Errorf("%s container %q is privileged.", w, c.name)
			}
			if effective(sc, pod, "readOnlyRootFilesystem") != true {
				t.Errorf("%s container %q does not resolve readOnlyRootFilesystem to "+
					"true. A compromised process can write anywhere in its own image, "+
					"including over the binary it is running. Where a process genuinely "+
					"writes to a path, mount an emptyDir on that path rather than "+
					"relaxing this.", w, c.name)
			}
			if effective(sc, pod, "runAsNonRoot") != true {
				t.Errorf("%s container %q does not resolve runAsNonRoot to true.", w, c.name)
			}
			if got := seccompTypeEffective(sc, pod); got != "RuntimeDefault" {
				t.Errorf("%s container %q resolves seccompProfile.type to %q, want %q.",
					w, c.name, got, "RuntimeDefault")
			}
			if !dropsAllCapabilities(sc) {
				t.Errorf("%s container %q does not drop ALL capabilities. Capabilities "+
					"are not inherited from the pod securityContext, so this has to be set "+
					"on the container and nowhere else.", w, c.name)
			}
			if added := capabilitiesAddedBack(sc); len(added) > 0 {
				t.Errorf("%s container %q adds %v back after dropping ALL. The restricted "+
					"profile permits exactly one, NET_BIND_SERVICE, and nothing in this chart "+
					"binds a privileged port. drop: [ALL] followed by an add is not a "+
					"confined container; it is the capability set someone chose.",
					w, c.name, added)
			}
		}
	}
}

// TestNoRenderedWorkloadUsesTheHostNamespaces keeps the chart's default posture
// admissible.
//
// hostNetwork was the shipped default for the admin gateway. Both the baseline
// and the restricted profiles forbid it, so a namespace enforcing either
// rejected the pod, and the operator who found that out found it out as a
// rejection with no hint of the cause. It is still reachable -- it is the
// strongest posture for a local-only admin plane -- but only by asking for it.
func TestNoRenderedWorkloadUsesTheHostNamespaces(t *testing.T) {
	for _, w := range renderedWorkloads(t) {
		for _, key := range []string{"hostNetwork", "hostPID", "hostIPC"} {
			if w.spec[key] == true {
				t.Errorf("%s sets %s: true in a shipped values profile. Both the baseline "+
					"and the restricted Pod Security Standards profiles forbid it, so the "+
					"profile cannot be installed into an enforcing namespace. It has to be "+
					"something a deployment opts in to, never a default.", w, key)
			}
		}
	}
}

// TestEveryRenderedWorkloadDeclinesItsServiceAccountToken checks the credential
// nothing in this chart needs.
//
// No workload here calls the Kubernetes API. A mounted token is a credential
// sitting in a container for no reason, and cloudflared -- the pod holding the
// tunnel credential -- was mounting one.
func TestEveryRenderedWorkloadDeclinesItsServiceAccountToken(t *testing.T) {
	for _, w := range renderedWorkloads(t) {
		if w.spec["automountServiceAccountToken"] != false {
			t.Errorf("%s does not set automountServiceAccountToken: false. Nothing in "+
				"this chart calls the Kubernetes API, so the token is a credential left "+
				"in the container for whatever gets into it.", w)
		}
		if _, ok := w.spec["serviceAccountName"].(string); !ok {
			t.Errorf("%s names no serviceAccountName, so it runs under the namespace's "+
				"`default` ServiceAccount along with everything else that did the same.", w)
		}
	}
}

// TestEveryRenderedContainerIsBounded checks resources.
//
// A container with no requests is scheduled best-effort and is the first thing
// evicted when a node runs short; a container with no memory limit can take the
// node down with it. Both are how a workload with no bounds becomes everyone
// else's problem.
func TestEveryRenderedContainerIsBounded(t *testing.T) {
	for _, w := range renderedWorkloads(t) {
		for _, c := range containersOf(t, w) {
			resources := mapAt(c.spec, "resources")
			requests := mapAt(resources, "requests")
			limits := mapAt(resources, "limits")

			for _, r := range []string{"cpu", "memory"} {
				if _, ok := requests[r]; !ok {
					t.Errorf("%s container %q has no resources.requests.%s. The pod is "+
						"scheduled best-effort and evicted first under node pressure.",
						w, c.name, r)
				}
			}
			if _, ok := limits["memory"]; !ok {
				t.Errorf("%s container %q has no resources.limits.memory. A leak in it "+
					"takes down the node rather than the pod.", w, c.name)
			}
		}
	}
}

// TestEveryRenderedContainerIsProbed checks that Kubernetes can tell whether the
// process is alive and whether it is ready to be sent traffic.
//
// A container with no readiness probe receives traffic the moment its process
// starts, which for anything that migrates a schema on boot is before it can
// serve. A container with no liveness probe is restarted only when it exits.
func TestEveryRenderedContainerIsProbed(t *testing.T) {
	for _, w := range renderedWorkloads(t) {
		// A Job's pod runs to completion: readiness has nothing to gate and
		// liveness would restart work that is finishing normally.
		if w.kind == "Job" || w.kind == "CronJob" {
			continue
		}
		for _, c := range containersOf(t, w) {
			// Kubernetes rejects readiness and liveness probes on an init
			// container that is not a restartable sidecar: it runs to
			// completion before the pod is started, like a Job (L-44's
			// migrate step is one).
			if c.init && !c.sidecar {
				continue
			}
			for _, probe := range []string{"readinessProbe", "livenessProbe"} {
				if mapAt(c.spec, probe) == nil {
					t.Errorf("%s container %q has no %s.", w, c.name, probe)
				}
			}
		}
	}
}

// TestNoRenderedImageFloats catches a mutable tag anywhere in the chart.
//
// mailpit shipped on :latest, so a rebuilt image replaced a running pod on any
// restart with nothing recording which build had been running before.
func TestNoRenderedImageFloats(t *testing.T) {
	for _, w := range renderedWorkloads(t) {
		for _, c := range containersOf(t, w) {
			image, _ := c.spec["image"].(string)
			if strings.Contains(image, "@sha256:") {
				continue // pinned to bytes; nothing can move underneath it
			}
			ref := image
			if i := strings.LastIndex(ref, "/"); i >= 0 {
				ref = ref[i+1:]
			}
			if strings.HasSuffix(ref, ":latest") || !strings.Contains(ref, ":") {
				t.Errorf("%s container %q uses image %q, whose tag the registry can move "+
					"underneath a running pod. Pin a version, and a digest as well where "+
					"the image is not built from this repository.", w, c.name, image)
			}
		}
	}
}

// TestTheHoneypotHoldsNoProductionCredential is the boundary the honeypot exists
// to create.
//
// The honeypot mounted the release Secret -- the production master key, HMAC
// secret, pepper, signing key, admin token and database passwords -- into the one
// component of this deployment that is advertised to attackers and meant to be
// broken into. Reaching the decoy was reaching the vault, while the docs called
// the honeypot isolated.
//
// The check is on the rendered manifest rather than the template, because the
// name is assembled from a helper and an override and it is the resolved value
// that decides what the kubelet mounts.
func TestTheHoneypotHoldsNoProductionCredential(t *testing.T) {
	for _, w := range renderedWorkloads(t) {
		if !strings.Contains(w.name, "honeypot") {
			continue
		}
		for _, name := range secretsReferencedBy(w) {
			if !strings.Contains(name, "honeypot") {
				t.Errorf("%s mounts Secret %q, which is not a honeypot Secret. The "+
					"honeypot is the component this deployment invites attackers into: "+
					"whatever it holds is what breaking the decoy yields. Give it its own "+
					"credentials via honeypotInstance.secrets.existingSecret.", w, name)
			}
		}
	}
}

// TestTheProductionWorkloadsHoldNoHoneypotCredential is the same boundary from
// the other side: a honeypot credential reaching production would mean the
// honeypot's keys unlock something real.
func TestTheProductionWorkloadsHoldNoHoneypotCredential(t *testing.T) {
	for _, w := range renderedWorkloads(t) {
		if strings.Contains(w.name, "honeypot") {
			continue
		}
		for _, name := range secretsReferencedBy(w) {
			if strings.Contains(name, "honeypot") {
				t.Errorf("%s mounts the honeypot Secret %q.", w, name)
			}
		}
	}
}

// secretsReferencedBy collects every Secret a workload reads, through a volume or
// through a secretKeyRef.
func secretsReferencedBy(w workload) []string {
	seen := map[string]bool{}
	volumes, _ := w.spec["volumes"].([]any)
	for _, entry := range volumes {
		volume, _ := entry.(map[string]any)
		if name, ok := mapAt(volume, "secret")["secretName"].(string); ok {
			seen[name] = true
		}
	}
	for _, key := range []string{"initContainers", "containers"} {
		list, _ := w.spec[key].([]any)
		for _, entry := range list {
			c, _ := entry.(map[string]any)
			env, _ := c["env"].([]any)
			for _, e := range env {
				item, _ := e.(map[string]any)
				ref := mapAt(mapAt(item, "valueFrom"), "secretKeyRef")
				if name, ok := ref["name"].(string); ok {
					seen[name] = true
				}
			}
			froms, _ := c["envFrom"].([]any)
			for _, f := range froms {
				item, _ := f.(map[string]any)
				if name, ok := mapAt(item, "secretRef")["name"].(string); ok {
					seen[name] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// The template half: no helm binary required
// ---------------------------------------------------------------------------

// sanctionedPodSecurityContextSources are the two ways a pod template in this
// chart may get a securityContext: the helper, or the values the product
// workloads expose for operators to tune.
var sanctionedPodSecurityContextSources = []string{
	`include "vault.podSecurityContext"`,
	".Values.podSecurityContext",
}

// sanctionedContainerSecurityContextSources are the same two for containers.
var sanctionedContainerSecurityContextSources = []string{
	`include "vault.containerSecurityContext"`,
	".Values.securityContext",
}

// chartWorkloadTemplates is the number of template files that currently render a
// pod. It exists so a refactor that stops the detection below from matching
// fails here instead of passing having checked nothing.
const chartWorkloadTemplates = 8

// TestEveryPodTemplateTakesItsSecurityContextFromOneOfTwoPlaces is the gate that
// survives a runner with no helm on it.
//
// The rendered checks above are the stronger ones, and they skip where helm is
// absent. This reads the templates as text instead, so a new workload that
// hand-rolls a securityContext -- or ships without one, which is how
// honeypot-postgres arrived -- fails either way.
func TestEveryPodTemplateTakesItsSecurityContextFromOneOfTwoPlaces(t *testing.T) {
	dir := filepath.Join(repoRoot(t), chartDir, "templates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}

	var checked int
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		src := commentFreeSource(t, filepath.Join(dir, e.Name()))
		// "containers:" at pod-template indentation is what marks a file as
		// carrying a workload. Nothing else in this chart has it.
		if !strings.Contains(src, "\n      containers:") {
			continue
		}
		checked++

		if !containsAny(src, sanctionedPodSecurityContextSources) {
			t.Errorf("charts/vault/templates/%s renders a pod template whose "+
				"securityContext comes from neither %q nor %q. Those are the two "+
				"definitions of the restricted profile in this chart; a third one "+
				"written inline is a third thing to keep correct, and it is the one "+
				"that gets forgotten.", e.Name(),
				sanctionedPodSecurityContextSources[0], sanctionedPodSecurityContextSources[1])
		}
		if !containsAny(src, sanctionedContainerSecurityContextSources) {
			t.Errorf("charts/vault/templates/%s renders a container whose "+
				"securityContext comes from neither %q nor %q. capabilities and "+
				"readOnlyRootFilesystem are container-level settings: no pod "+
				"securityContext supplies them.", e.Name(),
				sanctionedContainerSecurityContextSources[0],
				sanctionedContainerSecurityContextSources[1])
		}
	}

	if checked < chartWorkloadTemplates {
		t.Errorf("found pod templates in only %d chart files, expected at least %d, so "+
			"the detection above has stopped matching the workloads it is meant to check",
			checked, chartWorkloadTemplates)
	}
}

// ---------------------------------------------------------------------------
// The frontend image, which the chart cannot fix from its own side
// ---------------------------------------------------------------------------

// TestTheFrontendImageDoesNotRunAsRoot reads the Dockerfile, because the
// securityContext can only refuse to start a container that was built to need
// root. Both halves have to hold.
//
// The user is read from the LAST USER directive, because that is the one the
// image runs as. The Dockerfile switches to root to upgrade its packages, so a
// check that any `USER 101` appears would still pass with the switch back
// removed or moved above the upgrade, and the image would run nginx as root.
func TestTheFrontendImageDoesNotRunAsRoot(t *testing.T) {
	src := commentFreeSource(t, filepath.Join(repoRoot(t), "web", "Dockerfile"))

	if !strings.Contains(src, "nginx-unprivileged") {
		t.Error("web/Dockerfile no longer builds on an unprivileged nginx base. " +
			"Stock nginx binds port 80 and writes its pid and caches as root, so it cannot " +
			"run under the nonroot securityContext the chart applies: the pod CrashLoops, " +
			"and the tempting fix is to relax the securityContext.")
	}
	user, _, ok := lastDockerInstruction(dockerInstructions(src), "USER")
	switch {
	case !ok:
		t.Error("web/Dockerfile no longer declares USER 101, or any USER. The image then runs " +
			"as whatever user its base sets, and only the chart stands between a base that " +
			"changes it and a root nginx.")
	case user != "101":
		t.Errorf("the last USER in web/Dockerfile is %q, not 101. The last USER is the one the "+
			"image runs as, so the image's default user is no longer nginx-unprivileged's uid, "+
			"and only the chart stands between that and a root nginx.", user)
	}
}

// The frontend image is scanned as built, not as its base.
//
// web/Dockerfile pins its base by digest and upgrades the base's Alpine
// packages on top, because Alpine publishes fixes before upstream rebuilds the
// image. That makes the base and the image two different package sets: a scan
// of the digest reports findings the image no longer carries and never sees
// the upgrade layer. The two tests below and the one above hold the three
// parts together: the Dockerfile upgrades, it ends on the unprivileged uid, and
// the scan reads the image the Dockerfile builds.

// TestTheFrontendImageUpgradesItsPackages fails when web/Dockerfile stops
// upgrading the base's packages, or does it where it cannot work.
//
// The upgrade has to sit after the last FROM, or it upgrades a stage the image
// does not ship, and before the last USER, which puts the image back on uid 101
// and under which apk cannot write its database.
func TestTheFrontendImageUpgradesItsPackages(t *testing.T) {
	instrs := dockerInstructions(commentFreeSource(t, filepath.Join(repoRoot(t), "web", "Dockerfile")))

	_, from, ok := lastDockerInstruction(instrs, "FROM")
	if !ok {
		t.Fatal("web/Dockerfile has no FROM, so there is no image to check")
	}
	_, user, ok := lastDockerInstruction(instrs, "USER")
	if !ok {
		t.Fatal("web/Dockerfile has no USER; TestTheFrontendImageDoesNotRunAsRoot says why that fails")
	}

	upgrade := -1
	for i, in := range instrs {
		if in.keyword == "RUN" && strings.Contains(in.args, "apk upgrade") {
			upgrade = i
		}
	}
	switch {
	case upgrade < 0:
		t.Error("web/Dockerfile no longer runs `apk upgrade`. The pinned base then ships every " +
			"Alpine finding it was built with until upstream rebuilds it, which on 2026-12-12 was " +
			"10 HIGH with the fixes already published, and the scan of the built image fails on them.")
	case upgrade < from:
		t.Error("web/Dockerfile runs `apk upgrade` before its last FROM, so it upgrades a stage " +
			"the shipped image is not built from.")
	case upgrade > user:
		t.Error("web/Dockerfile runs `apk upgrade` after its last USER, which is the unprivileged " +
			"uid the image runs as. apk cannot write its database as that user; the upgrade " +
			"belongs between a USER root and the final USER 101.")
	}
}

// TestTheFrontendScanReadsTheBuiltImage fails when the nightly frontend job
// scans anything other than the image web/Dockerfile builds.
//
// The tag is taken from the build step and the scan has to name that tag, so
// a job that scans the FROM reference, or builds one thing and scans another,
// fails here rather than reporting on an image nobody runs.
func TestTheFrontendScanReadsTheBuiltImage(t *testing.T) {
	root := repoRoot(t)
	path := filepath.Join(root, ".github", "workflows", "nightly-security.yml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var wf struct {
		Jobs map[string]struct {
			If    string `yaml:"if"`
			Steps []struct {
				Uses string         `yaml:"uses"`
				Run  string         `yaml:"run"`
				With map[string]any `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	const jobID = "trivy-frontend-image"
	job, ok := wf.Jobs[jobID]
	if !ok {
		t.Fatalf("nightly-security.yml has no %s job, so nothing scans the frontend image", jobID)
	}
	if images, ok := wf.Jobs["trivy-image"]; !ok || job.If != images.If {
		t.Errorf("%s runs when %q and the product image scan when %q. The frontend image is "+
			"deployed by the same chart, so it has to be scanned on every path the others are.",
			jobID, job.If, images.If)
	}

	// The image reference on the last FROM, past any --platform style flag.
	fromRef := ""
	instrs := dockerInstructions(commentFreeSource(t, filepath.Join(root, "web", "Dockerfile")))
	if args, _, found := lastDockerInstruction(instrs, "FROM"); found {
		for _, f := range strings.Fields(args) {
			if !strings.HasPrefix(f, "--") {
				fromRef = f
				break
			}
		}
	}
	if fromRef == "" {
		t.Fatal("web/Dockerfile has no FROM with an image reference, so there is no base to tell " +
			"the built image apart from")
	}

	pinCheck, standIn, build, scans := -1, -1, -1, 0
	tag := ""
	for i, st := range job.Steps {
		if strings.Contains(st.Run, "web/Dockerfile") && strings.Contains(st.Run, "@sha256:") &&
			strings.Contains(st.Run, "exit 1") && pinCheck < 0 {
			pinCheck = i
		}
		if strings.Contains(st.Run, "web/dist") && standIn < 0 {
			standIn = i
		}
		fields := strings.Fields(st.Run)
		for j, f := range fields {
			if f == "scripts/ci-build-image.sh" && j+3 < len(fields) &&
				fields[j+2] == "web/Dockerfile" && fields[j+3] == "web" {
				build, tag = i, fields[j+1]
			}
		}
		if !strings.Contains(st.Uses, "aquasecurity/trivy-action") {
			continue
		}
		scans++
		ref := fmt.Sprint(st.With["image-ref"])
		if build < 0 || ref != tag {
			t.Errorf("%s step %d scans %q, which is not the image a step before it builds from "+
				"web/Dockerfile with scripts/ci-build-image.sh. web/Dockerfile upgrades its base's "+
				"packages, so the base and the built image are different package sets and only "+
				"the built one is what the chart runs.", jobID, i, ref)
		}
		if strings.Contains(ref, fromRef) {
			t.Errorf("%s step %d scans the FROM reference of web/Dockerfile, the base and not the "+
				"image built on it", jobID, i)
		}
		sev := fmt.Sprint(st.With["severity"])
		if !strings.Contains(sev, "HIGH") || !strings.Contains(sev, "CRITICAL") ||
			fmt.Sprint(st.With["exit-code"]) != "1" {
			t.Errorf("%s step %d scans with severity %q and exit-code %v. It has to fail on any "+
				"HIGH or CRITICAL, as every other image scan does.", jobID, i, sev, st.With["exit-code"])
		}
	}

	if build < 0 {
		t.Errorf("%s no longer builds the image with `scripts/ci-build-image.sh <tag> "+
			"web/Dockerfile web`, so there is no built image for it to scan", jobID)
	}
	if scans == 0 {
		t.Errorf("%s runs no aquasecurity/trivy-action step, so it scans nothing", jobID)
	}
	if pinCheck < 0 {
		t.Errorf("%s no longer refuses a web/Dockerfile whose FROM carries no digest. The digest "+
			"is what decides which nginx build the image is; without the check a tag repoint "+
			"can change it between two builds of the same commit.", jobID)
	}
	if build >= 0 && (standIn < 0 || standIn > build) {
		t.Errorf("%s does not create web/dist before the build. It is the SPA build output and "+
			"not in the repository, so `COPY dist/` fails and the job goes red without scanning.",
			jobID)
	}
}

// TestTheDockerfileReaderFindsTheUserTheImageRunsAs proves the reader the
// frontend gates rely on can fail: a USER root left last is reported as root,
// and a USER 101 that survives only in a comment does not count.
func TestTheDockerfileReaderFindsTheUserTheImageRunsAs(t *testing.T) {
	for _, tc := range []struct {
		name, src, want string
	}{
		{"root then 101", "FROM x\nUSER root\nRUN apk upgrade --no-cache\nUSER 101\n", "101"},
		{"101 then root", "FROM x\nUSER 101\nUSER root\n", "root"},
		{"101 only in a comment", "FROM x\nUSER root\n# USER 101\n", "root"},
		{"lower-case keyword", "from x\nuser root\n", "root"},
		{"continued line", "FROM x\nRUN apk \\\n    upgrade\nUSER \\\n  101\n", "101"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			instrs := dockerInstructions(blankComments(t, "web/Dockerfile", tc.src))
			got, _, ok := lastDockerInstruction(instrs, "USER")
			if !ok || got != tc.want {
				t.Errorf("last USER = %q, %v; want %q, true. Instructions read: %+v", got, ok, tc.want, instrs)
			}
		})
	}
}

// dockerInstruction is one Dockerfile instruction: the keyword in upper case,
// and its arguments with continued lines joined.
type dockerInstruction struct {
	keyword string
	args    string
}

// dockerInstructions splits comment-free Dockerfile source into instructions.
//
// A trailing backslash continues an instruction, which is Docker's default
// escape character. A parser directive that changes it is a comment by the time
// this runs and is not honored; no Dockerfile in this tree sets one. Blank
// lines are skipped, inside a continuation too, as Docker skips them.
func dockerInstructions(src string) []dockerInstruction {
	var out []dockerInstruction
	var cur strings.Builder
	flush := func() {
		text := strings.TrimSpace(cur.String())
		cur.Reset()
		if text == "" {
			return
		}
		keyword, args, _ := strings.Cut(strings.Join(strings.Fields(text), " "), " ")
		out = append(out, dockerInstruction{keyword: strings.ToUpper(keyword), args: args})
	}
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasSuffix(trimmed, `\`) {
			cur.WriteString(strings.TrimSuffix(trimmed, `\`))
			cur.WriteString(" ")
			continue
		}
		cur.WriteString(trimmed)
		flush()
	}
	flush()
	return out
}

// lastDockerInstruction returns the arguments and index of the last
// instruction with the given keyword, and whether there is one.
func lastDockerInstruction(instrs []dockerInstruction, keyword string) (string, int, bool) {
	for i := len(instrs) - 1; i >= 0; i-- {
		if instrs[i].keyword == keyword {
			return instrs[i].args, i, true
		}
	}
	return "", -1, false
}

// TestTheFrontendKeepsItsWritablePaths pins the mounts a read-only root needs.
//
// Drop one and the pod crashes on startup, which reads as
// "readOnlyRootFilesystem broke it" and invites removing the wrong line.
// Matched as a whole mountPath value rather than as a substring: "/tmp" is a
// prefix of every path under it, so a Contains check stays green when the mount
// is renamed to "/tmpX", which is precisely the edit this must catch.
func TestTheFrontendKeepsItsWritablePaths(t *testing.T) {
	src := readFileString(t, filepath.Join(repoRoot(t), chartDir, "templates", "frontend.yaml"))

	for _, path := range []string{"/var/cache/nginx", "/var/run", "/tmp"} {
		if !hasMountPath(src, path) {
			t.Errorf("charts/vault/templates/frontend.yaml no longer mounts a writable volume at "+
				"%s. nginx needs it under readOnlyRootFilesystem, and without it the pod fails "+
				"to start in a way that points at the wrong setting.", path)
		}
	}
}

// TestTheFrontendImageTagIsPinnedToTheChart stops the tag drifting back to a
// floating one.
//
// A frontend on `latest` means two pods in the same release can serve different
// builds, a rollback does not roll the frontend back, and the version an
// incident is reconstructed against is whatever the registry happened to hold.
func TestTheFrontendImageTagIsPinnedToTheChart(t *testing.T) {
	src := commentFreeSource(t, filepath.Join(repoRoot(t), chartDir, "templates", "frontend.yaml"))

	if !strings.Contains(src, ".Chart.AppVersion") {
		t.Error("charts/vault/templates/frontend.yaml no longer falls back to .Chart.AppVersion " +
			"for the image tag. An unset frontend.image.tag then renders an unpinned reference.")
	}
	if strings.Contains(src, ":latest") {
		t.Error("charts/vault/templates/frontend.yaml pins the frontend to :latest")
	}
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

// renderedCache holds the rendered workloads for the lifetime of the test
// binary, so six `helm template` runs serve every test in this file.
var renderedCache []workload

func renderedWorkloads(t *testing.T) []workload {
	t.Helper()
	if renderedCache != nil {
		return renderedCache
	}
	helm := requireTool(t, "helm",
		"the rendered manifests cannot be produced and only the template-level half of the "+
			"workload-hardening gate runs (TestEveryPodTemplateTakesItsSecurityContextFromOneOfTwoPlaces)")

	root := repoRoot(t)
	var all []workload
	for _, profile := range valuesProfiles {
		args := []string{
			"template", "release", chartDir,
			"--namespace", "vault",
			// Required whenever the admin gateway is enabled, and rendering has
			// to reach the gateway for this gate to see it.
			"--set", "adminGateway.tls.secretName=admin-tls",
		}
		if profile != "" {
			args = append(args, "-f", filepath.Join(chartDir, profile))
		}
		args = append(args, chartRenderBaseline...)

		cmd := exec.Command(helm, args...) // #nosec G204 -- fixed args over paths inside this repo
		cmd.Dir = root
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("helm template with %s failed: %v\n%s", profileName(profile), err, stderr.String())
		}
		all = append(all, workloadsIn(t, profile, stdout.Bytes())...)
	}

	if len(all) == 0 {
		t.Fatal("no workloads found in any rendered profile, so this gate would pass " +
			"on an empty chart")
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].profile != all[j].profile {
			return all[i].profile < all[j].profile
		}
		return all[i].name < all[j].name
	})
	renderedCache = all
	return all
}

func profileName(profile string) string {
	if profile == "" {
		return "values.yaml (chart defaults)"
	}
	return profile
}

// workloadsIn pulls the pod templates out of one rendered manifest stream.
func workloadsIn(t *testing.T, profile string, manifest []byte) []workload {
	t.Helper()
	var out []workload

	decoder := yaml.NewDecoder(bytes.NewReader(manifest))
	for {
		var doc map[string]any
		if err := decoder.Decode(&doc); err != nil {
			break
		}
		if doc == nil {
			continue
		}
		kind, _ := doc["kind"].(string)
		name := "<unnamed>"
		if n, ok := mapAt(doc, "metadata")["name"].(string); ok {
			name = n
		}

		podSpec := mapAt(mapAt(mapAt(doc, "spec"), "template"), "spec")
		if podSpec == nil {
			// A CronJob nests one level deeper. Anything else without a pod
			// template is a Service, a ConfigMap or a policy object.
			podSpec = mapAt(mapAt(mapAt(mapAt(mapAt(doc, "spec"), "jobTemplate"), "spec"), "template"), "spec")
		}
		if podSpec == nil {
			continue
		}
		if !workloadKinds[kind] {
			t.Errorf("%s: %s/%s carries a pod template under a kind this gate does not "+
				"enumerate. Add %q to workloadKinds, or it ships unchecked.",
				profileName(profile), kind, name, kind)
			continue
		}
		out = append(out, workload{profile: profile, kind: kind, name: name, spec: podSpec})
	}
	return out
}

// container is one entry of .containers or .initContainers.
type container struct {
	name string
	spec map[string]any
	// init is an entry of initContainers; sidecar one of those with
	// restartPolicy: Always, which runs alongside the main containers.
	init    bool
	sidecar bool
}

func containersOf(t *testing.T, w workload) []container {
	t.Helper()
	var out []container
	for _, key := range []string{"initContainers", "containers"} {
		list, _ := w.spec[key].([]any)
		for i, entry := range list {
			spec, ok := entry.(map[string]any)
			if !ok {
				t.Errorf("%s has a malformed %s[%d]", w, key, i)
				continue
			}
			name, _ := spec["name"].(string)
			if name == "" {
				name = fmt.Sprintf("%s[%d]", key, i)
			}
			restart, _ := spec["restartPolicy"].(string)
			out = append(out, container{
				name: name, spec: spec,
				init: key == "initContainers", sidecar: restart == "Always",
			})
		}
	}
	if len(out) == 0 {
		t.Errorf("%s renders no containers", w)
	}
	return out
}

// ---------------------------------------------------------------------------
// Reading rendered YAML
// ---------------------------------------------------------------------------

// mapAt returns the nested map at key, or nil. It never panics on a missing or
// wrongly typed level, so callers can chain it.
func mapAt(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	nested, _ := m[key].(map[string]any)
	return nested
}

// intAt reads an integer field, tolerating the several numeric types a YAML
// decoder can hand back.
func intAt(m map[string]any, key string) (int, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[key].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	default:
		return 0, false
	}
}

// effective resolves a value the way the kubelet does: the container's own where
// it sets one, the pod's otherwise.
func effective(containerSC, podSC map[string]any, key string) any {
	if containerSC != nil {
		if v, ok := containerSC[key]; ok {
			return v
		}
	}
	if podSC != nil {
		if v, ok := podSC[key]; ok {
			return v
		}
	}
	return nil
}

func seccompType(sc map[string]any) string {
	name, _ := mapAt(sc, "seccompProfile")["type"].(string)
	if name == "" {
		return "<unset>"
	}
	return name
}

func seccompTypeEffective(containerSC, podSC map[string]any) string {
	if got := seccompType(containerSC); got != "<unset>" {
		return got
	}
	return seccompType(podSC)
}

// dropsAllCapabilities checks the container drops every capability. Capabilities
// are not inherited from the pod securityContext, so only the container's own
// value counts.
func dropsAllCapabilities(containerSC map[string]any) bool {
	drop, _ := mapAt(containerSC, "capabilities")["drop"].([]any)
	for _, entry := range drop {
		if name, _ := entry.(string); strings.EqualFold(name, "ALL") {
			return true
		}
	}
	return false
}

// capabilitiesAddedBack returns every capability the container asks for beyond
// the one the restricted profile permits.
//
// Dropping ALL and adding one back is a single securityContext away, and until
// 1.0.0 nothing saw it: putting `capabilities: {drop: [ALL], add: [SYS_ADMIN]}`
// into the chart's default container securityContext left this suite green and
// the compliance suite green, because the compliance scan reads
// charts/vault/templates/ and the container securityContext lives in
// values.yaml. Every rendered container in a default install would have carried
// CAP_SYS_ADMIN.
func capabilitiesAddedBack(containerSC map[string]any) []string {
	add, _ := mapAt(containerSC, "capabilities")["add"].([]any)
	beyond := make([]string, 0, len(add))
	for _, entry := range add {
		name, _ := entry.(string)
		if strings.EqualFold(name, "NET_BIND_SERVICE") {
			continue
		}
		beyond = append(beyond, name)
	}
	return beyond
}

func containsAny(src string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(src, n) {
			return true
		}
	}
	return false
}

// hasMountPath reports whether the template mounts a volume at exactly this
// path, comparing the whole YAML value rather than a substring so a renamed
// mount cannot satisfy it by prefix.
func hasMountPath(src, path string) bool {
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "mountPath:") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(trimmed, "mountPath:"))
		value = strings.Trim(value, `"'`)
		if value == path {
			return true
		}
	}
	return false
}

// TestEveryChartImageGoesThroughTheImageHelper: an image reference built by
// hand ignores image.digest. The production Deployment did exactly that --
// "repository:tag" -- so an operator pinning the vault image by digest, which
// values.yaml says wins over the tag, was still running whatever the tag named,
// while the honeypot reading the same values honored it.
func TestEveryChartImageGoesThroughTheImageHelper(t *testing.T) {
	dir := filepath.Join(repoRoot(t), chartDir, "templates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		for i, line := range strings.Split(commentFreeSource(t, filepath.Join(dir, e.Name())), "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "image:") {
				continue
			}
			checked++
			if !strings.Contains(trimmed, `include "vault.image"`) {
				t.Errorf("charts/vault/templates/%s:%d builds its image by hand (%s); use "+
					"vault.image so image.digest is honored", e.Name(), i+1, trimmed)
			}
		}
	}
	if checked < 8 {
		t.Errorf("found only %d image: lines; the scan has stopped matching the templates", checked)
	}
}
