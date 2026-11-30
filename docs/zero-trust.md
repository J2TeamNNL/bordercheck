# Enforcing BorderCheck with Cloudflare Zero Trust

BorderCheck itself only looks and reports. To make access depend on it, the portal answers Cloudflare Zero
Trust's **device posture** checks: before Access lets a person into an application, Cloudflare asks how that
device stands. A machine that is not enrolled,
has failed a check for too long, shows signs of compromise or has gone silent loses access.

- [How the score works](#how-the-score-works)
- [What you need](#what-you-need)
- [Set up the client in Posture only mode](#set-up-the-client-in-posture-only-mode), and [the `warp` check](#turn-on-the-warp-check) that tells people to install it
- [Set up the integration](#set-up-the-integration) (once)
- [Enforce it](#enforce-it): Access applications, and phones
- [Roll it out](#roll-it-out) without locking everyone out
- [Troubleshooting](#troubleshooting) and [limits](#limits)

## How the score works

Cloudflare polls the portal at `POST /posture/cloudflare` with the devices its client (WARP) knows; the portal
answers a score from 0 to 100 for each:

| Machine | Score |
|---|---|
| Compliant | 100 |
| Warnings or errors only ("attention"), within the role's `access.warn_grace` (default 7 days) | 90 |
| A check fails ("non-compliant"), within the role's `access.fail_grace` (default 3 days) | 70 |
| Past those grace periods | 0 |
| **Signs of compromise**: always, no grace | 0 |
| Silent: no report for `SILENT_DAYS`, or the role's `report.interval` + 2 days if longer (a weekly role: 9 days) | 0 |
| Revoked, never reported, not enrolled, unknown device | 0 |

With a posture rule **score ≥ 60**, a machine gets time to fix what BorderCheck found and loses access after; a
compromised one loses it at once. A warning of **low** severity never takes access away: it stays on the
person's report, and a machine with nothing else scores 100. The grace runs from when the oldest current warning (or fail) began; waived
checks do not count. Each role sets its own in its policy ([`access`](policies.md#access)):

```json
{ "access": { "warn_grace": "168h", "fail_grace": "72h" } }
```

Go durations up to `2160h` (90 days); `"0"` = no grace. Only the portal's owner can change them (not a named
admin, not MCP), and the portal leaves the section out of the policy it sends to machines.

**Matching a device to a machine.** By hardware serial number (BorderCheck v0.5.19 and later send it); a device
whose serial matches no machine is matched by the email the person was invited with and the short hostname
(`Ans-MacBook-Pro` = `ans-macbook-pro.local`). Several installs matching one device (BorderCheck installed again on the same computer): the one that reported last counts.
So people must sign in to WARP with the **same email** their BorderCheck invite was sent to.

## What you need

- A Cloudflare Zero Trust organisation, with the Cloudflare One client (WARP) on every device you want to let in,
  enrolled in that organisation, in **Posture only** mode: the client reports the device's posture and routes no
  traffic, so nothing else changes on people's machines or networks.
- The portal on a **hostname in a zone of the same Cloudflare account** (a custom domain such as
  `bordercheck.example.com`), so an Access application can sit in front of `/posture/cloudflare`. A
  `*.workers.dev` address can't carry a path-scoped Access application. Keep `workers_dev` on if machines already
  report there.
- The portal at a version with `/posture/cloudflare` and migration `0009` applied.

Without the client, a device is unknown to Cloudflare and fails every posture check. Most people do not have it
yet when you start, so set the client up once ([next section](#set-up-the-client-in-posture-only-mode)) and
**turn on the `warp` check**: BorderCheck then tells each person what is missing, long before you enforce
anything.

## Set up the client in Posture only mode

Once, before anyone installs the client. In Posture only mode the Cloudflare One client (WARP) only proves which
device it is and reports its posture: it routes no traffic and changes no DNS. The client's window calls it
**Device Information Only**; `warp-cli settings` shows `Mode: PostureOnly`.

### A. Who may enroll

Zero Trust dashboard, the device settings' **Device enrollment permissions**: an Allow rule for your people,
e.g. emails ending in `@example.com`. People sign in with your identity provider (or a one-time PIN by email)
when they enroll.

### B. Posture only for every device

Dashboard: **Team & Resources → Devices → Device profiles → General profiles → Default → Edit → Service mode →
Posture only → Save**. Or:

```sh
cf zero-trust devices profiles default update --service-mode-v2-mode posture_only --dry-run   # then without --dry-run
```

Clients pick the change up within a minute or two. Set it **before** people connect: the default mode,
"Traffic and DNS", sends all of a device's traffic through Cloudflare Gateway. People cannot choose the mode:
the client has no setting for it, and it applies only once the client is signed in to your team (right after
signing in, the client may show another mode for a minute while it fetches the profile).

### C. Client certificates for one zone

In Posture only mode the client proves the device with a certificate from your account, so certificate
provisioning must be on for one zone of the account (any zone; the portal's is fine). Without it every client
stays at **Unable** with the reason *Failed to set mTLS Identity*.

There is no switch for it in the dashboard and no `cf` command: create an API token with **Zone → SSL and
Certificates → Edit** for that zone (short expiry), then:

```sh
curl -X PATCH "https://api.cloudflare.com/client/v4/zones/<zone id>/devices/policy/certificates" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" --data '{"enabled": true}'
```

Delete the token afterwards. This only issues certificates; it requires mTLS nowhere. Each enrolled device holds
one client certificate of that zone, and a zone has 100 active ones by default: revoke those of devices you
remove (**SSL/TLS → Client Certificates**, named by the device ID).

### D. Try it on one computer

What each person will do, so try it on your own computer first. The same steps for people (and their AI
assistants) are in [Setting up the Cloudflare One client](warp.md), which every `warp` finding links to.

1. **Install** the client: macOS `brew install --cask cloudflare-warp`, Windows `winget install Cloudflare.Warp`,
   or the installer from <https://one.one.one.one/>; Linux, the `cloudflare-warp` package from
   <https://pkg.cloudflareclient.com/>. Installing asks for an administrator password.
2. **Open Cloudflare WARP** and, on its first screen, choose **Cloudflare One Client → Continue**. *Private
   browsing* is the free consumer WARP: it does not enroll the device and does not count.

   <p align="center"><img src="img/warp-first-run.png" width="520" alt="The client's first screen, What would you like to use the client for: Private browsing (no set up or login required), or Cloudflare One Client (requires Cloudflare One login), each with a button."></p>

3. **Enter the team name** (the part before `.cloudflareaccess.com`) and sign in with the **same email** the
   BorderCheck invite was sent to.
4. The window shows **Connected · Device Information Only**:

   <p align="center"><img src="img/warp-connected.png" width="520" alt="The client's window after enrolling: Connected, Device Information Only, with a Disconnect button."></p>

   From a terminal: `warp-cli status` says `Connected`, `warp-cli registration show` says `Account type: Team`
   and your team as `Organization`.

Someone who chose Private browsing earlier can enroll with `warp-cli registration new <team>`.

### Turn on the `warp` check

The `warp` check (from v0.5.21) looks at the Cloudflare One client (WARP) on the machine: installed,
registered to your Zero Trust team, connected, and, if you ask for it, in "Posture only" mode. It is **off by
default**; turn it on in the policy of every role whose people must get through Zero Trust:

```json
{ "checks": { "warp": { "enabled": true, "team": "<your team name>", "posture_only": true } } }
```

- `team`: your Zero Trust team name (`<team>.cloudflareaccess.com`). A client registered to another team, or to
  none (the free consumer WARP), does not count.
- `posture_only`: also expect the "Posture only" service mode.

What it finds is a **warning**, never a fail: the person sees what to do on their report page and in a
notification (install, choose Cloudflare One Client, enter the team name, connect), and the machine counts as
"attention", within `access.warn_grace` once you enforce. The service mode comes from the device profile
([B](#b-posture-only-for-every-device)), not from the person: set it before turning `posture_only` on. The portal leaves the check, and waivers of
it, out of the policy it serves to machines older than v0.5.21 (they would refuse it), so you can turn it on at
once: each machine starts checking when it updates. Every finding and its fix:
[Policies → warp](policies.md#warp).

## Set up the integration

Five steps, in the Zero Trust dashboard or with the [`cf` CLI](https://developers.cloudflare.com/) (set
`CLOUDFLARE_ACCOUNT_ID`; run each write with `--dry-run` first). Nothing here blocks anyone yet: enforcement is
the [next section](#enforce-it).

### 1. A service token for Cloudflare to call the portal

Dashboard: **Access → Service auth → Service tokens → Create**, e.g. `BorderCheck posture`, duration one year.
Copy the **client ID** and **client secret** into your password manager: the secret is shown once.

```sh
cf zero-trust access service-tokens create --name "BorderCheck posture" --duration 8760h
```

The response holds the secret: send it straight to your secret store rather than to the terminal or a log.
Note when the token expires: the integration stops working then (renew it before).

### 2. An Access application in front of the posture path

Dashboard: **Access → Applications → Add an application → Self-hosted**, domain = the portal's hostname, path
`posture/cloudflare`. One policy: action **Service Auth**, include **Service token** = the token from step 1.
After saving, copy the application's **Application Audience (AUD) tag**.

```sh
cf zero-trust access applications create --body '{
  "type": "self_hosted",
  "name": "BorderCheck posture",
  "domain": "bordercheck.example.com/posture/cloudflare",
  "policies": [{ "name": "Posture service token", "decision": "non_identity",
                 "include": [{ "service_token": { "token_id": "<service token id>" } }] }]
}'
```

Cloudflare's own calls are the only ones that get through: people, even signed-in ones, are refused at the
door, and the portal also refuses any Access JWT that carries an email.

### 3. Tell the portal

In the portal's Wrangler config, under `vars`, then deploy:

| Var | Value |
|---|---|
| `ACCESS_TEAM_DOMAIN` | `<team>.cloudflareaccess.com` |
| `POSTURE_ACCESS_AUD` | the AUD tag from step 2 |
| `POSTURE_CLIENT_ID` | optional: the service token's client ID; then only that token gets answers. Several, separated by commas, when more than one Zero Trust organisation polls this portal (below) |

Setting `ACCESS_TEAM_DOMAIN` alone does not put the dashboard behind Access (that needs `ACCESS_AUD` too).
Without `POSTURE_ACCESS_AUD`, `/posture/cloudflare` answers 404.

**A second Zero Trust organisation** (another company on the same portal, with its own Cloudflare account):
create one more service token in the portal's account, add it to the step 2 policy (Include → Service token,
next to the first), and add its client ID to `POSTURE_CLIENT_ID`. Then, in the other account, do steps 4 and 5
with that token and the same URL. The Access application stays in the portal's account; the other organisation
only needs its token.

### 4. The custom service provider

Dashboard: **Integrations → Service providers → Add → Custom service provider**: the client ID and secret from
step 1, REST API URL `https://<portal hostname>/posture/cloudflare`, polling frequency e.g. 10 minutes (1 minute is accepted: a fixed machine gets in sooner).

```sh
cf zero-trust devices posture integrations create --name "BorderCheck" --type custom_s2s --interval 10m \
  --config-api-url "https://bordercheck.example.com/posture/cloudflare" \
  --config-access-client-id "<client id>" --config-access-client-secret "$SECRET"   # from your secret store
```

### 5. The posture check

Dashboard: **Reusable components → Posture checks → Service provider checks → Add**: provider = the
integration from step 4, **Score** greater than or equal to **60**. Give it an expiration, so that if the portal
can't be reached devices fail instead of keeping an old pass. Cloudflare wants a schedule with it, and the
expiration at least 15 minutes longer than the schedule (e.g. schedule 10 minutes, expiration 30).

```sh
cf zero-trust devices posture rules create --body '{
  "name": "BorderCheck score >= 60", "type": "custom_s2s", "schedule": "10m", "expiration": "30m",
  "input": { "connection_id": "<integration id>", "operator": ">=", "score": 60 }
}'
```

(The rule's `description` is limited to 100 characters.)

From now on Cloudflare shows each device's result (**My Team → Devices → a device → Posture checks**) but no
policy uses it yet: a dry run you can watch.

## Enforce it

Add the check from step 5 to the policies that decide who gets in. Start with one application (see
[Roll it out](#roll-it-out)).

### Access applications (web apps, SSH and databases behind Tunnel)

For each self-hosted application: **Policies → the Allow policy → Add require → Device posture → "BorderCheck
score >= 60"**. A `require` must hold on top of the `include` rules (who the person is), so existing identity
rules stay as they are. Bypass and Service Auth policies (webhooks, agents, health checks) are not people's
devices: leave them alone.

**First turn mTLS on for the application's hostname**, or the requirement refuses everyone, compliant or not.
In Posture only mode no traffic goes through the client, so Access knows the device only by the client
certificate the browser presents, and a browser presents one only to a hostname that asks:
**SSL/TLS → Client Certificates → Hosts → Edit**, add the hostname (or
`cf certificate-authorities hostname-associations update --zone <zone> --body '{"hostnames":[…]}'`; the list
replaces the one there). This asks for a certificate and refuses nobody: no mTLS rule or WAF rule is needed,
the Access policy does the refusing. The first time, the browser asks which certificate to use: the one named
with the device ID. Tested with a hostname in the zone that has certificate provisioning
([C](#c-client-certificates-for-one-zone)); for a hostname in another zone, turn provisioning on there too and
try it on one computer before enforcing.

Check it from one computer before anyone else is affected: Access's refusal page lists **MTLS Status**.
`SUCCESS` with the device ID as common name means the device was recognised and the score decided; `NONE`
means the browser sent no certificate (the hostname is not in Hosts, or the person cancelled the certificate
prompt: quit the browser and try again).

### Tell people why they were refused

Access's own page says "Forbidden" and nothing else. The portal has a page for it, `/blocked`: what to check
on the machine, in the person's language. On each application set **both** deny URLs to
`https://<portal>/blocked`: `custom_non_identity_deny_url` is the one a failed device posture uses,
`custom_deny_url` the one for identity rules (in the dashboard: the application's **Block page** settings).
Access does not tell the page who was refused or why, so it lists every likely reason.

The page can narrow it down if it can see the certificate itself: add one hostname of the portal (its custom
domain) to its zone's mTLS hosts and set the var `BLOCKED_MTLS_HOST` to that hostname. Opened there, the page
says whether the browser sent the device's certificate (if not: the client, the certificate prompt, or a
browser that does not use the system's certificates, such as Firefox) or the device was recognised (then it is
BorderCheck's result or the account). A browser asks which certificate to use as soon as it connects to an
mTLS hostname, so put the portal's other hostname (`<name>.workers.dev`) in the deny URLs: there the page
asks nothing and has a **Diagnose** button that leads to the mTLS hostname. BorderCheck itself is not affected
as long as machines report to the other hostname; a Go program is not asked for a certificate either way.

### One link for people to try: `/test`

Before enforcing on real applications, give people a link that only tells them whether their machine would get
in: `https://<portal>/test`. Create a self-hosted Access application for `<portal>/test` (the portal's hostname
must be in the mTLS hosts, as above): one Allow policy with your people in `include` and the posture check in
`require`, both deny URLs set to the portal's `/blocked`. Set the portal's var `PASSED_ACCESS_AUD` to the
application's AUD tag and deploy. A machine that qualifies sees "This device qualifies for access"; any other
lands on `/blocked` with what to check. (`/passed` is the same page under an older name: add it to the
application as a second hostname and path if you gave that link out.)

The browser asks which certificate to use when the link opens: that is the device's certificate, the one named
with the device ID, and every enforced application will ask the same the first time.

### Phones and tablets: let them through (the default) or not

BorderCheck does not run on iOS or Android, so a phone never passes the BorderCheck check. Zero Trust tells a
phone apart only when it runs the **Cloudflare One Agent** app signed in to your team: without it, Access sees
who the person is but not what device they are on, and any posture requirement fails.

To let phones through (recommended default), create two Cloudflare One Client checks once, **OS version**,
iOS and Android, each with the oldest version you accept. A phone that is not kept up to date is the easiest one
to exploit, so this is the most useful signal Zero Trust has about a phone; the versions the Cloudflare One
client still supports are a sensible floor (in November 2026: iOS 18, Android 14):

```sh
cf zero-trust devices posture rules create --body '{"name": "Mobile: iOS 18 or later", "type": "os_version",
  "match": [{"platform": "ios"}], "input": {"version": "18.0.0", "operator": ">="}}'
cf zero-trust devices posture rules create --body '{"name": "Mobile: Android 14 or later", "type": "os_version",
  "match": [{"platform": "android"}], "input": {"version": "14.0.0", "operator": ">="}}'
```

Raise the versions over time (`cf zero-trust devices posture rules update <id> --body …`). A posture result
only exists for a device whose client is enrolled in your team, so passing the OS version check also shows the
app is running and signed in to the right team.

Then, in each application where you require the BorderCheck check, add a **second Allow policy** next to it:

| Policy | Include (any of) | Require (all of) |
|---|---|---|
| Computers | your people (e.g. emails ending in `@example.com`) | Device posture: *BorderCheck score >= 60* |
| Phones | Device posture: *Mobile: iOS 18 or later*, *Mobile: Android 14 or later* | your people (the same identity rule) |

Access lets a person in when any Allow policy matches, so phones pass the second one and computers must pass the
first. To keep phones out of an application, leave the Phones policy out of it.

**What Zero Trust cannot tell about a phone.** Whether it is jailbroken or rooted, or a simulator or emulator:
the client has no such check. That takes an MDM or mobile threat defense product (Intune, Jamf, Lookout…)
connected as another service provider. Until then, let phones into the applications where that risk is
acceptable and leave the Phones policy out of the sensitive ones (admin panels, databases, SSH, cluster
consoles): those then stay reachable only from computers that pass BorderCheck.

## Roll it out

1. **Set up, don't enforce.** [The client in Posture only mode](#set-up-the-client-in-posture-only-mode), steps
   1–5, and [the `warp` check](#turn-on-the-warp-check) on in each role, so people hear from BorderCheck that
   they need the client. Check device results in Zero Trust and the portal's filters
   (*Fail, error or warn*, *Silent*): who would lose access today, and why (not enrolled, WARP signed in with
   another email, an old warning past its grace…).
2. **Announce a date.** Tell people what to do by when: install BorderCheck from their invite, sign in to WARP
   with the same email, fix what their report page lists, and open [the test link](#one-link-for-people-to-try-test)
   until it says the machine qualifies. A machine that already has a warning older than
   `warn_grace` (or a fail older than `fail_grace`) loses access the moment you enforce: give the date enough
   room, or raise the grace for the first weeks (owner, in the role's `access`).
3. **Enforce on one application** first, ideally one used daily by people who can report problems quickly.
   Open it yourself from a compliant computer before telling anyone: a missing mTLS host refuses everybody.
4. **Then the rest**, application by application.
5. **Undo** = remove the posture requirement from a policy. Nothing on the portal side needs to change.

## Troubleshooting

A device scores 0 though the person has BorderCheck:

- **No client, or registered elsewhere.** The `warp` check on the machine says which: not installed, Private
  browsing (the consumer WARP), another team, not connected.
- **Client stuck at "Unable — Failed to set mTLS Identity".** Certificate provisioning is off for the zone
  ([C](#c-client-certificates-for-one-zone)), or the zone has no free client-certificate slot.
- **Client connected in another mode** ("Traffic and DNS"): the device profile's service mode
  ([B](#b-posture-only-for-every-device)).
- **Different email.** WARP's user and the BorderCheck invite must be the same address (case does not matter).
- **No serial and a different hostname.** Before v0.5.19 there is no serial; the short hostname in WARP must
  match the one in the portal. Update BorderCheck (it updates itself daily when the policy allows).
- **On a Mac the browser asks for an administrator's name and password again and again** ("wants to use the
  System keychain"). Cloudflare's client keeps the device certificate in the System keychain, and that prompt has
  no "Always Allow". Once per machine: `bordercheck warp-key` (v0.5.26; it asks for an administrator's password
  once, and the `warp` check warns, low, until it is done), or by hand: Keychain Access > System > Certificates > the certificate named by the
  device ID > its *Imported Private Key* > Access Control > *Allow all applications to access this item* > Save
  Changes, then quit the browser and open it again. `/blocked` and `/test` carry these steps, folded. A person
  who pressed Cancel or Deny is sent no certificate prompt again until the browser is quit completely.
- **`kubectl`, a CLI or another non-browser client gets a 302.** It cannot present the device certificate, so a
  policy that requires the posture rule refuses it. Leave the requirement off applications used that way
  (Rancher, `cloudflared` TCP/SSH, MCP servers), or give those clients their own policy.
- **Everyone is refused, with "MTLS Status: NONE" on Access's page.** The application's hostname is not in the
  zone's mTLS hosts ([Enforce it](#access-applications-web-apps-ssh-and-databases-behind-tunnel)).
- **Past the grace.** The machine page in the portal shows each check's "since".
- **Silent.** No report for `SILENT_DAYS` (or the role's report interval + 2 days): the service stopped or the machine was off; `bordercheck status`
  on the machine says why.
- **Revoked**, or **signs of compromise**: by design.

The integration shows errors in Zero Trust: check the service token has not expired, the Access application's
path and policy, and the portal's `POSTURE_ACCESS_AUD` / `POSTURE_CLIENT_ID`.

## Limits

- BorderCheck's view is what each machine reports about itself: it raises the bar for everyone, it is not
  hardware attestation, and a person with admin rights on their machine can lie to it.
- Changes show at Cloudflare's next poll (the integration's interval, then the check's schedule). Access checks the device on every
  request, so an open session does not keep a machine in; a SaaS application is only checked at sign-in.
- Applications that sign people in with Google directly (not through Access) are not covered: put them behind
  Access first.
