# Setting up adotaint in Azure Pipelines

From the first scan to a required check on pull requests, in Azure DevOps Services. You need
permission to create a pipeline and, from step 5, to edit branch policies.

## 1. Add the pipeline

Copy two files from [templates](../templates) to `.azuredevops/adotaint/` in your repository:

- `azure-pipelines.yml`, the pipeline;
- `adotaint.config.yml`, the configuration. Every line is a comment: it can wait.

If your main branch is not `main`, change it in the `include:` lines. Commit, then create
a pipeline: **Pipelines > New pipeline > Azure Repos Git** (or **GitHub**, which asks you to
authorize the repository) **> your repository > Existing Azure Pipelines YAML file**, and
choose the file.

The run downloads a pinned release, checks its SHA-256 and scans the repository. The agent
must be Linux x64 (the default is a Microsoft-hosted one) and reach `github.com` and
`release-assets.githubusercontent.com`.

## 2. Read the first run

| Result | Meaning | What to do |
|---|---|---|
| Passed | In the pipelines it scanned: no new problem at or above `failOn` (High), and no gap you did not accept | Go to step 4 |
| Failed, *new findings* | The log lists each one with its line and fix | Fix it, or accept it for now (step 3) |
| Failed, *could not be analyzed* | Something is a coverage gap | See [below](#when-something-cannot-be-analyzed) |
| Failed, *the scan did not run* | Wrong configuration, usually | The log says which line |

## 3. Accept what is already there

Old problems should not block today's work.

1. In the summary of the run open the published artifact, `adotaint-1`, and download
   `adotaint.baseline.json`.
2. Read the findings in the log of the same run: the baseline accepts **all** of them. Fix
   first the ones you do not want to accept, and run again.
3. Commit the file next to the pipeline.

From then on, of the problems at or above `failOn`, only new ones fail the run; the known ones
stay in the log, marked `(baseline)`.

Set `baselineExpires` in the configuration, so that somebody looks at them again.

## 4. Name your pipelines

List every pipeline definition of the repository under `entryPoints` in
`adotaint.config.yml`. **Pipelines > All** shows them; the YAML path is in the settings of each.

Do not skip this before you make the check required. Without the list adotaint looks for
pipelines by itself, and leaves out a file that another, fully analyzed one includes as a
template. That is usually right, but a pull request can add such a file on purpose and hide a
pipeline. A pass speaks only for the pipelines in the list: add new ones to it.

## 5. Check pull requests

- **Azure Repos:** Project settings > Repositories > your repository > Policies > your main
  branch > **Build validation** > add the pipeline, *Automatic* and *Optional*, without a path
  filter. Draft pull requests do not start it.
- **GitHub repositories:** the `pr:` section already starts it. For forks, see the pipeline's
  [trigger settings](https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/github).

## 6. Decide who can change the check

When the files are in the scanned repository, a pull request also carries the pipeline, its
configuration and its baseline, and Azure Pipelines may run that version before anybody
reviews it. So give this pipeline access to nothing it does not need:

- a Microsoft-hosted agent, no secrets, no service connections, no variable groups;
- every job still gets an access token of the build identity: keep *Limit job authorization
  scope to current project* and *Protect access to repositories in YAML pipelines* on, and
  that identity without rights to push or to administer.

Then choose one of these ways to protect the check itself.

**Required reviewers.** The simple way, for one repository. An author can still turn the run
green by editing these files, but cannot *merge* that without the owners' approval. In the
same policies page:

- add **Automatically included reviewers**: *Required*, path filter
  `/.azuredevops/adotaint/*`, the people who own the check, without *Allow requestors to
  approve their own changes*;
- under **Require a minimum number of reviewers**, reset the votes when there are new changes
  and prohibit the most recent pusher from approving;
- give *Bypass policies* and *Edit policies* only to people you trust with the check.

On GitHub: CODEOWNERS for the folder and for CODEOWNERS itself, a required review from code
owners, stale approvals dismissed on new commits, and no bypass for untrusted roles.

**A central repository.** The strong way, and one place for many repositories: the pipeline,
the configuration and the baseline are not in the pull request. Keep the files in an Azure
Repos repository of the same organization that only its owners can change, and follow the
lines marked `CENTRAL` in the pipeline.

Tested on Azure Repos: a pull request that added an injection and disabled YML001 in its own
configuration passed the check kept in the same repository, and failed the central one.

To set it up:

1. uncomment `resources` and name the repository to scan;
2. uncomment the checkout of `app`;
3. set `settings`, `target`, `targetId` and `targetVersion` as the comments say;
4. create the pipeline there, and add it as build validation **in the scanned repository**, in
   place of the one of step 5 if you had it.

For a repository `web`, whose main branch is `develop`:

```yaml
# pipeline-checks/web/azure-pipelines.yml, next to adotaint.config.yml and adotaint.baseline.json
trigger:
  branches:
    include: [main]            # the main branch of pipeline-checks

resources:
  repositories:
    - repository: app
      type: git
      name: MyProject/web
      ref: refs/heads/develop
      trigger:
        branches:
          include: [develop]

variables:
  - name: settings
    value: self/web
  - name: target
    value: app
  - name: targetId
    value: $[ resources.repositories['app'].id ]
  - name: targetVersion
    value: $[ resources.repositories['app'].version ]
  # ...the other variables, and the steps with the checkout of app, as in the template
```

- `entryPoints` are paths of the scanned repository: remove
  `.azuredevops/adotaint/azure-pipelines.yml` if it was in the list and you deleted it.
- The `resources` entry is what lets a policy of another repository start the pipeline:
  without it the check never starts.
- The first run may wait for permission to use the repository: open its summary, then
  **View** > **Permit**. Keep the two repositories in the same project: across projects the
  build identity needs extra permissions
  ([how](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/access-tokens)).
- Use one pipeline for each scanned repository.

## 7. Make it required

Only now, with the pipelines named and the check protected. In the build validation policy
choose *Required*, and let the result expire immediately when the main branch is updated: an
old green run says nothing about the new merge. If an expired check does not start again by
itself, queue it from the pull request. On GitHub, make the check required in the
branch protection rule, with *Require branches to be up to date before merging*.

What a required check does **not** cover, in either variant, and a reviewer must see:

- a **new pipeline** that is not in `entryPoints`;
- a change to the repository or `ref` an alias points to under `resources`: adotaint reads
  the checkout you give it, not the one the pipeline declares.

## When something cannot be analyzed

adotaint fails a run it could not complete, because a pass would mean nothing. The log gives
the reason and the first places; `report.json`, in the artifact, has the full list.

- **`ExternalTemplate`**, the most common: a `template: x.yml@shared` from another repository.
  Declare `shared` under `resources` with the repository and `ref` your pipelines use (and
  without a `trigger`), check it out as the comments in the pipeline show, and set
  `templateRepositories` to `shared=shared`.
- **Templates scanned on their own**: list the real pipelines under `entryPoints` in the
  configuration. It also removes the findings that come only from this.
- **Something you cannot change**: set `acceptIncomplete` to `'true'`. Gaps stay in the log
  but no longer fail the run, and neither do those that come later.

## Send the findings to Advanced Security

With GitHub Advanced Security for Azure DevOps enabled on the repository, set
`advancedSecurity` to `'true'`: findings become code scanning alerts. In a central pipeline
also uncomment `advancedsecurity.publish.repository`, or they go to the wrong repository.

## Update adotaint

Change `adotaintVersion` and `adotaintSha256` together, in a reviewed pull request. The
digest is the `linux_amd64` line of `checksums.txt` in the
[release](https://github.com/cescomar/adotaint/releases). Read the changelog first: a new
version may find more.
