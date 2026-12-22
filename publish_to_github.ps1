$ErrorActionPreference = 'Stop'
$Repository = 'thdev-afk/NetZeroMail'
$VersionTag = 'v1.8.0'

Write-Host 'NetZero Mail GitHub publisher' -ForegroundColor Cyan
Write-Host "Target repository: https://github.com/$Repository"
Write-Host 'This creates a PUBLIC repository so the app can check updates without a built-in GitHub token.'

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw 'Git was not found. Install Git for Windows, then run this script again: https://git-scm.com/download/win'
}
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw 'GitHub CLI was not found. Install it, run gh auth login, then rerun this script: https://cli.github.com/'
}

& gh auth status | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host 'Sign in to GitHub in the browser that opens...'
    & gh auth login --hostname github.com --git-protocol https --web
    if ($LASTEXITCODE -ne 0) { throw 'GitHub sign-in did not complete.' }
}

if (-not (Test-Path '.git')) {
    & git init --initial-branch=main
    if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the local Git repository.' }
}

$login = (& gh api user --jq .login).Trim()
$userId = (& gh api user --jq .id).Trim()
if ($login -ne 'thdev-afk') {
    throw "GitHub CLI is signed in as '$login'. Sign in as thdev-afk before creating the configured update repository."
}
if (-not (& git config user.name)) { & git config user.name $login }
if (-not (& git config user.email)) { & git config user.email "$userId+$login@users.noreply.github.com" }

& git add --all
if ($LASTEXITCODE -ne 0) { throw 'Git could not stage the project files.' }
& git diff --cached --quiet
$stagedDiffExit = $LASTEXITCODE
if ($stagedDiffExit -eq 1) {
    & git commit -m 'NetZero Mail 1.8.0 with GitHub background updater'
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the initial source commit.' }
}
elseif ($stagedDiffExit -ne 0) {
    throw 'Git could not inspect staged changes.'
}

& gh repo view $Repository --json name | Out-Null
$repoExists = ($LASTEXITCODE -eq 0)
if (-not $repoExists) {
    & gh repo create $Repository --public --source . --remote origin --push --description 'NetZero Mail for Windows with encrypted LAN synchronization and verified GitHub background updates.'
    if ($LASTEXITCODE -ne 0) { throw 'GitHub could not create the repository. Check your account permissions and try again.' }
}
else {
    $remotes = @(& git remote)
    if ($remotes -notcontains 'origin') {
        & git remote add origin "https://github.com/$Repository.git"
    }
    & git branch -M main
    & git push -u origin main
    if ($LASTEXITCODE -ne 0) { throw 'Could not push the source to GitHub.' }
}

& git tag -a $VersionTag -m "NetZero Mail $VersionTag" 2>$null
if ($LASTEXITCODE -ne 0) {
    # The tag may already exist locally; do not move it automatically.
    & git rev-parse --verify $VersionTag | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the release tag.' }
}
& git push origin $VersionTag
if ($LASTEXITCODE -ne 0) { throw 'Could not push the release tag to GitHub.' }

Write-Host ''
Write-Host 'Source pushed. GitHub Actions will now compile the Windows EXE, build the manual setup installer, and publish the v1.8.0 release.' -ForegroundColor Green
Write-Host "Repository: https://github.com/$Repository"
Write-Host "Actions:    https://github.com/$Repository/actions"
Write-Host "Releases:   https://github.com/$Repository/releases"
Write-Host ''
Write-Host 'When the Windows Release workflow finishes, open NetZero Mail > Updates > Check Now.'
