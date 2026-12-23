"""r0678 / r0681 (CD, variant A: approval-2 unchanged): changes.json, the canonical list of what a saved terraform plan will do.

  deus-witness-tf-changes [PLAN_JSON | -] [-o changes.json]        from the output of `terraform show -json tfplan` (a file or stdin)
  deus-witness-tf-changes --plan tfplan [--terraform PATH] [-o F]   runs `terraform show -json tfplan` itself (no network: show reads the
                                                                    plan and the providers already installed by `terraform init`)
  ... --check FILE                                                  exit 0 when FILE has exactly the bytes this plan gives, 1 when not
                                                                    (in the format FILE declares: an approval of a -1 file still checks)
  ... --format 1 | 2 | 3                                            write the old dw-tf-changes-1 / -2 / -3 (the server no longer asks with them)

r0687: what this code writes is dw-tf-changes-5: the rule called "-4" and "r0685 (-4)" in the text below, under a name of its own.
dw-tf-changes-4 is READ (a stored request is still shown) and never WRITTEN: clients 0.2.125 and 0.2.126 wrote different lists under
that name (14 of 115 measured plans; on 6 the list of 0.2.125 does not name an inbound opening of an Azure or Google rule), so nobody
can say which rule a -4 file followed. `--format 4` is refused, and `--check` of a -4 file is an error (exit 2), never SAME.

A person approves the SHA-256 of two files: the saved plan `tfplan` (what `terraform apply tfplan` executes) and `changes.json` (what the
approval screen shows). The apply job rebuilds changes.json from the plan with this same code and compares the bytes, so "shown" is
bound to "applied" by a hash, not by trust in a page (contract/release/SPEC.md, "Deployment: convention").

changes.json (dw-tf-changes-5 = the members of -4, r0684: `world` by the rule of r0684 / r0685 and `unknown`; dw-tf-changes-3 of r0682: `world` by the rule of
r0682, no `unknown`; dw-tf-changes-2 of r0681 without `world`), one JSON object, canonical bytes:
  {"format":"dw-tf-changes-5",
   "plan_reads":[{"address":CONFIG_ADDR,"type":T}, ...],
   "reads":[{"address":ADDR,"type":T}, ...],
   "resources":[{"action":A,"address":ADDR,"type":T[,"deposed":KEY][,"from":ADDR][,"import":true]
                 [,"attrs":[PATH, ...]][,"bools":{PATH:[BEFORE,AFTER], ...}][,"provisioners":[P, ...]][,"world":[PATH, ...]][,"unknown":[PATH, ...]]}, ...]}
  A            create | update | delete | replace | forget | move | import
  attrs        present exactly when A is update: the NAMES of the attributes that differ between before and after (or are known only
               after apply, or change their sensitivity), as dotted paths of at most 3 steps, list indexes dropped
               ("ingress.cidr_blocks"), sorted, unique. A subtree marked sensitive is named, never descended into.
  bools        (r0681, by a RULE, not a list of names) present on an update when at least one of its attrs is a BOOLEAN that changed
               and may be shown: true or false on both sides (not null, not unknown after apply: after_unknown not marked), not
               sensitive on either side (before_sensitive / after_sensitive mark neither it nor anything above it), reached
               through objects only (no list on the way: a list index is dropped from the path, so one path could hold several
               values). Its value is [BEFORE, AFTER], two different booleans: {"deletion_protection":[true,false]}. Every other
               changed attribute stays a name only. Keys are a subset of attrs.
  provisioners present when A is create, replace or delete and the resource block of the configuration has provisioners: their
               types in the order of the configuration ("local-exec", "remote-exec", "file", ...). The JSON of terraform does not say
               `when = destroy`, so a creation-time provisioner is also named on a delete (said too often, never too seldom).
  world        (r0682, dw-tf-changes-3 and -4; by a RULE, one bit per path, no value) present on a create, update or replace when the
               NEW value (after) lets the whole internet in: an address of prefix length 0 ("0.0.0.0/0", "::/0", any spelling
               ipaddress reads so), or "*" / "Internet" / "Any" in an attribute named ..address(es) / ..address_prefix(es)
               (azurerm), anywhere inside the value (lists and nested rules included).
               dw-tf-changes-4 ONLY (r0684: the adversary hid the bit four ways; -3 keeps the rule of r0682 above, with "*" only
               in ..address_prefix(es), so that a -3 file is the bytes client 0.2.124 wrote): (a) a block larger than any private range, IPv4
               shorter than /8 or IPv6 shorter than /7 ("0.0.0.0/1" + "128.0.0.0/1" is the whole internet without a /0);
               (b) a RANGE: one object whose own attributes hold the first address (0.0.0.0, ::) and the last
               (255.255.255.255, ffff:..:ffff), as azurerm_mssql_firewall_rule start_ip_address / end_ip_address;
               (c) a value marked SENSITIVE is looked at too (`sensitive("0.0.0.0/0")` hid it): the one bit "this is the whole
               internet" is not a secret; no name inside a sensitive subtree leaves the plan, the subtree is named as one;
               (d) on an update, a CHANGED attribute of an object whose own attributes are open, though the open address did
               not change (ports 443 -> 0-65535 on a rule that already said 0.0.0.0/0): the rule is open and it is not the rule
               the person knew. r0685 (L3 on azurerm and google): the WHOLE rule: its own attributes, `destination..` too (the
               protected side of an inbound rule), and all that is nested in it (google `allow` / `deny` blocks), an outward
               block inside it and its own words for people (`description` as text; `tags`, `tags_all`, `labels` as maps of
               strings) left out;
               (e) r0685: an object that says itself that it lets nobody in (access / action / rule_action "deny", only `deny`
               blocks, `disabled` true: _shut, a dictionary) opens nothing by its own attributes; Deny -> Allow is named by (d);
               (f) r0685: a google_compute_firewall with no source at all is open to everybody (_DEFAULT_OPEN, a table).
               Not looked at: a value unknown until apply (after_unknown: see `unknown`; in -3 a sensitive one neither); an
               OUTWARD direction (a path step or a resource type with egress /
               destination / outbound, an object whose "direction" is Outbound / EGRESS, whose "type" is egress or whose "egress"
               is true) and route types (a default route 0.0.0.0/0 is not an opening). Paths as attrs (3 steps, list indexes
               dropped), sorted, unique; on an update they are among attrs (an open rule nothing of which changes is not named).
  unknown      (r0684, dw-tf-changes-4 only; by a RULE over NAMES, no value: there is none yet) present on a create, update or
               replace when a new value is NOT KNOWN UNTIL APPLY (after_unknown) and a NAME says it is the address of an inbound
               rule: its own attribute name or one above it is a name of addresses (_UNK_ADDR: cidr(s), cidr_block(s),
               source_ranges, ip_range(s), ip_rule(s), address_prefix(es), source_address(es), start_ip / end_ip(_address),
               authorized_network(s), allowed_ips), or its own name is that of a whole inbound rule (_UNK_RULE: ingress, inbound,
               security_rule(s), firewall_rule(s), network_rules, network_acls, ip_restriction(s)):
               `cidr_blocks = [terraform_data.x.output]` is "0.0.0.0/0" only when apply runs, and no rule over the plan can see
               it. The screen says that the address is decided at apply and cannot be shown; it is NOT put in `world` (a rule
               "from the address of a machine made in this plan" is not an opening). The name is that of the unknown value itself
               (a list keeps the name of its attribute): `ingress` wholly unknown is named, a known rule whose
               `security_groups` is unknown is not. Left out as for world: outward directions, route types; and the types that
               define a network (..vpc, ..subnet, ..subnetwork, ..network, ..virtual_network). A sensitive subtree is named as
               one. Paths as attrs, sorted, unique; on an update they are among attrs. A DICTIONARY: a name it does not know is
               not said (SPEC 9.5).
               Not said (L3 on terraform 1.17.3, 23.12.2026): `ingress` of a CREATED aws_security_group / aws_network_acl of
               hashicorp/aws that is wholly unknown, has no value and has no expression in the configuration of that resource:
               the provider computes it, the resource lets nobody in (_COMPUTED_RULE: a table of measured facts, not a rule
               over names: elsewhere a `dynamic` block with an unknown for_each gives the very same plan JSON).
               world and unknown are not written for terraform_data of terraform's built-in provider (_INERT: it only keeps a
               value; the address is judged where it is used).
  reads        data sources terraform reads DURING APPLY (mode "data", actions ["read"]): `data "external"` runs a program,
               `data "http"` sends a request.
  plan_reads   data sources of the configuration that are not in `reads`: terraform read them at `terraform plan`, BEFORE any
               approval (an approval does not cover them; the screen says so). Addresses of the configuration, without instance keys.
  resources sorted by (address, deposed), reads and plan_reads by address; keys sorted; separators "," ":"; ASCII only (other
  characters as \\uXXXX); one "\\n" at the end.
dw-tf-changes-1 (r0678) is the same without attrs, provisioners, reads and plan_reads; dw-tf-changes-2 (r0681) is -3 without world;
dw-tf-changes-3 (r0682) is -4 without unknown and with world by the rule of r0682. All three are still parsed (parse_doc) and
still written (--format 1 / 2 / 3; --check rebuilds in the format of the approved file), byte for byte as their own release wrote
them, so a receipt over a -1, -2 or -3 file verifies as before. A reader that knows only -1 refuses a -2 file by its
"format" member: explicitly, never as a shorter list.
NO attribute values but the booleans of `bools`: `terraform show -json` holds the before/after values, and some are secrets; only
addresses, actions, resource types, attribute NAMES, the before/after of a changed non-sensitive known boolean, and provisioner
types leave the plan, and (-3, -4) the one bit "open to the whole internet" of a known new value (-4: a sensitive one too), as the
NAME of its attribute in `world` (never the address itself), and (-4) the NAME of an address that is not known until apply. A boolean is one bit that the name already tells the meaning of (on/off); a
sensitive one is never written. Plain no-op changes are not listed (a no-op that moves or imports is).
Fail closed: a plan JSON this code does not understand (another format_version major, an unknown action list, an errored plan, a
duplicate address, no configuration, provider actions) is an error, never a shorter list.

One source, two places: this file is shipped BYTE-IDENTICAL as mcp/deus_witness/tfchanges.py (the client: CLI and the apply check);
the server imports this one. Standard library only; no danger words here (those are the server's and the page's:
server/app/tfdeploy.py, web/js/release.js)."""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys

FORMAT1 = "dw-tf-changes-1"
FORMAT2 = "dw-tf-changes-2"
FORMAT3 = "dw-tf-changes-3"       # r0682: -2 and `world` (by the rule of r0682, the bytes client 0.2.124 writes)
FORMAT4 = "dw-tf-changes-4"       # r0684: `world` by the rule of r0684, and `unknown`. r0687: READ only (two rules wrote this name)
FORMAT5 = "dw-tf-changes-5"       # r0687: the members of -4; `world` and `unknown` by the rule of r0685 (the bytes client 0.2.126 wrote as -4)
FORMAT = FORMAT5                  # what this code writes unless asked for an old one
FORMATS = (FORMAT1, FORMAT2, FORMAT3, FORMAT4, FORMAT5)      # what parse_doc reads
WRITTEN = (FORMAT1, FORMAT2, FORMAT3, FORMAT5)               # what document() writes
RICH = (FORMAT2, FORMAT3, FORMAT4, FORMAT5)    # the formats with attrs, provisioners, reads and plan_reads
WORLDED = (FORMAT3, FORMAT4, FORMAT5)     # the formats with `world`
UNKNOWNED = (FORMAT4, FORMAT5)            # the formats with `unknown`
NOT_WRITTEN = ("%s is no longer written or checked: clients 0.2.125 and 0.2.126 wrote different lists under this name; make "
               "changes.json again with a current deus-witness-tf-changes (%s) and ask for a new approval" % (FORMAT4, FORMAT5))
MAX_RESOURCES = 20000
MAX_ATTRS = 512                   # attribute paths of one updated resource
MAX_PROVISIONERS = 32
ATTR_DEPTH = 3
RUNS_PROVISIONERS = ("create", "replace", "delete")
ACTIONS = ("create", "update", "delete", "replace", "forget", "move", "import")
HAS_AFTER = ("create", "update", "replace")
# r0682 (world): what lets the whole internet in, by a rule over the NEW value; outward directions and routes are not an opening
_WORLD_WORDS = ("*", "internet", "any")                                     # only in an ..address_prefix(es) attribute (azurerm)
_PREFIX_ATTR = re.compile(r"(?:^|_)address(?:es)?(?:_prefix(?:es)?)?$")     # r0684 (-4): ..addresses too (azurerm_firewall_* source_addresses)
_PREFIX_ATTR3 = re.compile(r"(?:^|_)address_prefix(?:es)?$")                # the rule of -3 (r0682), kept so that -3 bytes stay -3 bytes
WORLD_V4_BELOW, WORLD_V6_BELOW = 8, 7     # r0684: a block larger than any private range (10.0.0.0/8, fc00::/7) is not a private network
_OUTWARD = re.compile(r"(?:^|_)(?:egress|destination|destinations|outbound)(?:_|$)")
_ROUTE = re.compile(r"(?:^|_)(?:route|routes|route_table)(?:_|$)")
# r0685 (-4): the DIRECTION words of _OUTWARD alone. "destination" names an END of a rule, not its direction: in an inbound rule it is
# the protected side (azurerm destination_port_range is the port the internet reaches), so a nested block under egress / outbound is
# outside an open inbound rule, an attribute named destination.. is part of it.
_AWAY = re.compile(r"(?:^|_)(?:egress|outbound)(?:_|$)")
# r0685 (-4): a rule that lets NOBODY in, said by the very object that holds the address (never inherited by a nested object).
# A DICTIONARY of three names and one word, on purpose no wider ("default_action = Deny" with ip_rules ALLOWS the addresses):
# an own attribute access / action / rule_action whose known value is "deny" (any case, nothing around it), and no other of the
# three saying anything else; or `deny` blocks with no `allow` block (google_compute_firewall); or `disabled` known true.
_VERDICT = ("access", "action", "rule_action")
# r0685 (-4): the own attributes of an open rule whose change is not "the rule changed". A DICTIONARY of four names, each only in
# the form its name promises: `description` as a known string (free text), `tags` / `tags_all` / `labels` as a map of strings
# (or wholly unknown: hashicorp/aws recomputes tags_all whenever tags change). Before r0685 nothing nested in a rule was named at all.
_TEXT_ONLY = ("description",)
_LABELS = ("tags", "tags_all", "labels")
WORLD_DEPTH = 64
# r0684 (-4, unknown): the attribute NAMES under which an inbound rule keeps its addresses, or a whole inbound rule. A dictionary (the
# value does not exist yet, so only the name can be asked): a name it does not know is not said (SPEC 9.5, known limit).
# _UNK_ADDR: the name of the addresses themselves (anything unknown under it counts: authorized_networks.value); _UNK_RULE: the name of
# a whole inbound rule (counts when the rule itself is unknown, not when one attribute of a known rule is: its security_groups, a port).
_UNK_ADDR = re.compile(r"(?:^|_)(?:cidrs?|cidr_blocks?|source_ranges|ip_ranges?|ip_rules?|address_prefix(?:es)?|source_address(?:es)?|"
                       r"start_ip(?:_address)?|end_ip(?:_address)?|authorized_networks?|allowed_ips)(?:_|$)")
_UNK_RULE = re.compile(r"(?:^|_)(?:ingress|inbound|security_rules?|firewall_rules?|network_rules|network_acls|ip_restrictions?)(?:_|$)")
# ... and the resource types that DEFINE a network (a new VPC's ipv6_cidr_block is always "known after apply"; it lets nobody in)
_NETDEF = re.compile(r"(?:^|_)(?:vpc|subnet|subnetwork|network|virtual_network)$")
# r0684 L3 (23.12.2026, terraform 1.17.3, hashicorp/aws 5.100.0): a NEW aws_security_group whose configuration writes no `ingress`
# gets `ingress` "known after apply" from the provider (a computed attribute): nobody is let in by that resource, and it is every new
# group of the pattern AWS recommends (rules as separate resources, each judged by itself). Not said as `unknown`, but ONLY where
# ALL of this holds: the resource is created; the provider is the one named here; the whole attribute is unknown and has no value;
# the configuration of that resource has NO expression of that name (`ingress = <unknown>` has one); and the (type, name) is in this
# table of MEASURED facts: there a `dynamic` block with an unknown for_each (which the configuration JSON does not show at all)
# gives a rule with unknown fields, not a wholly unknown attribute. It is not a rule over names on purpose: measured the same day,
# `dynamic "ingress"` with an unknown for_each in aws_default_network_acl (a true nested block) gives exactly the plan of an
# untouched attribute (wholly unknown, no value, nothing in the configuration), so "wholly unknown and absent = computed" would hide it.
_COMPUTED_RULE = {("registry.terraform.io/hashicorp/aws", "aws_security_group"): ("ingress",),
                  ("registry.terraform.io/hashicorp/aws", "aws_network_acl"): ("ingress",),
                  # r0685 L3 (terraform 1.17.3, hashicorp/azurerm 4.81.0): the same for a new group without inline rules; there
                  # `dynamic "security_rule"` with an unknown for_each gives a rule with unknown fields, and
                  # `security_rule = <unknown>` has an expression of that name: both stay said
                  ("registry.terraform.io/hashicorp/azurerm", "azurerm_network_security_group"): ("security_rule",)}
# r0685 (-4): an inbound rule WITHOUT a source is open to everybody in Google Cloud ("When you omit a source specification in an
# ingress rule, Google Cloud uses the default source IPv4 address range 0.0.0.0/0"; hashicorp/google 6.50.0 accepts
# `source_ranges = []` at plan). A default of one API cannot be seen by a rule over the plan, so this is a TABLE: (provider, type)
# -> the attributes that are its sources; all of them empty = open, named by the first.
_DEFAULT_OPEN = {("registry.terraform.io/hashicorp/google", "google_compute_firewall"): ("source_ranges", "source_tags", "source_service_accounts"),
                 ("registry.terraform.io/hashicorp/google-beta", "google_compute_firewall"): ("source_ranges", "source_tags", "source_service_accounts")}
# r0684 L3: terraform_data of terraform's built-in provider only keeps a value (input -> output): it opens nothing, whatever the value
# is. An address kept there is judged where it is used (world, or unknown when it arrives at apply). Its provisioners are still listed.
_INERT = {("terraform.io/builtin/terraform", "terraform_data")}
_TYPE = re.compile(r"[a-z0-9][a-z0-9_]{0,127}")
_KEY = re.compile(r"[\x21-\x7e]{1,64}")
_PROV = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_NAME = re.compile(r"[A-Za-z0-9_-]{1,255}")
_MODSTEP = re.compile(r'module\.([A-Za-z0-9_-]+)(?:\[(?:[0-9]+|"(?:[^"\\]|\\.)*")\])?(?:\.|$)')
EXIT_OK, EXIT_DIFFERS, EXIT_ERROR = 0, 1, 2


class GenError(ValueError):
    pass


def _addr(v, what):
    if not isinstance(v, str) or not 1 <= len(v) <= 1024 or any(ord(c) < 0x20 or ord(c) == 0x7f for c in v):
        raise GenError("%s: an address of 1..1024 characters without control characters" % what)
    return v


def _action(actions, change):
    """terraform's change.actions -> one of ACTIONS, or None (not listed). Unknown lists raise: never a shorter list."""
    if not isinstance(actions, list) or not all(isinstance(x, str) for x in actions):
        raise GenError("change.actions: a list of strings")
    a = tuple(actions)
    if a == ("create",):
        return "create"
    if a == ("update",):
        return "update"
    if a == ("delete",):
        return "delete"
    if a in (("delete", "create"), ("create", "delete")):
        return "replace"
    if a == ("forget",):
        return "forget"
    if a in (("read",), ("no-op",)):
        return None
    raise GenError("change.actions %r: not a list this generator knows (refused, not skipped)" % (actions,))


def _modpath(s, what):
    """module_address of a resource instance ('module.a["k"].module.b[0]') -> ("a", "b"): the module calls, instance keys dropped."""
    if s is None:
        return ()
    if not isinstance(s, str) or not s:
        raise GenError("%s: a module address" % what)
    out, i = [], 0
    while i < len(s):
        m = _MODSTEP.match(s, i)
        if not m:
            raise GenError("%s %r: not a module address this generator can read" % (what, s))
        out.append(m.group(1))
        i = m.end()
    if s.endswith("."):
        raise GenError("%s %r: not a module address" % (what, s))
    return tuple(out)


def _config(plan):
    """configuration of the plan JSON -> ({(modpath, type, name): [provisioner types]} of managed resources,
    [(modpath, type, name)] of data sources, {(modpath, type, name): {names of the expressions the configuration writes}} of managed
    resources). Raises GenError: without the configuration nothing can be said of what apply runs."""
    conf = plan.get("configuration")
    if not isinstance(conf, dict) or not isinstance(conf.get("root_module", {}), dict):
        raise GenError("configuration: missing in the plan JSON; dw-tf-changes-2/-3 cannot say what apply runs (refused, not guessed)")
    prov, data, exprs = {}, [], {}

    def walk(mod, path, depth):
        if depth > 64:
            raise GenError("configuration: modules nested deeper than 64")
        res = mod.get("resources", [])
        if not isinstance(res, list):
            raise GenError("configuration: resources is not a list")
        for r in res:
            if not isinstance(r, dict) or not isinstance(r.get("type"), str) or not isinstance(r.get("name"), str):
                raise GenError("configuration: a resource without type and name")
            mode = r.get("mode", "managed")
            if not _TYPE.fullmatch(r["type"]) or not _NAME.fullmatch(r["name"]):
                raise GenError("configuration: resource type or name %r %r" % (r["type"], r["name"]))
            k = (path, r["type"], r["name"])
            if mode == "data":
                data.append(k)
                continue
            if mode != "managed":
                raise GenError("configuration: resource mode %r: managed or data" % (mode,))
            ex = r.get("expressions", {})
            if not isinstance(ex, dict):
                raise GenError("configuration: expressions of %s.%s is not an object" % (r["type"], r["name"]))
            exprs.setdefault(k, set()).update(ex)
            ps = r.get("provisioners")
            if ps is None:
                continue
            if not isinstance(ps, list) or len(ps) > MAX_PROVISIONERS:
                raise GenError("configuration: provisioners of %s.%s: a list of at most %d" % (r["type"], r["name"], MAX_PROVISIONERS))
            types = []
            for x in ps:
                if not isinstance(x, dict) or not isinstance(x.get("type"), str) or not _PROV.fullmatch(x["type"]):
                    raise GenError("configuration: a provisioner of %s.%s without a readable type" % (r["type"], r["name"]))
                types.append(x["type"])
            if types:
                prov[k] = prov.get(k, []) + types
        calls = mod.get("module_calls", {})
        if not isinstance(calls, dict):
            raise GenError("configuration: module_calls is not an object")
        for name, c in calls.items():
            if not _NAME.fullmatch(name) or not isinstance(c, dict):
                raise GenError("configuration: module call %r" % (name,))
            sub = c.get("module", {})
            if not isinstance(sub, dict):
                raise GenError("configuration: module %r" % (name,))
            walk(sub, path + (name,), depth + 1)

    walk(conf.get("root_module", {}), (), 0)
    return prov, data, exprs


def _computed_rules(r, ch, t, exprs, what):
    """r0684 L3: the names of whole inbound rules of a CREATED resource that are unknown only because the provider computes them
    (see _COMPUTED_RULE): not `unknown`. Anything not exactly that shape stays said."""
    names = _COMPUTED_RULE.get((r.get("provider_name"), t), ())
    if not names or not isinstance(r.get("name"), str):
        return ()
    written = exprs.get((_modpath(r.get("module_address"), "%s.module_address" % what), t, r["name"]))
    um, a = ch.get("after_unknown"), ch.get("after")
    if written is None or not isinstance(um, dict) or not isinstance(a, dict):
        return ()
    return tuple(k for k in names if um.get(k) is True and a.get(k) is None and k not in written
                 and _marks(_sub(ch.get("after_sensitive"), k)) is None)


def _canon(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"))


def _sub(mask, k):
    if isinstance(mask, dict):
        return mask.get(k)
    if isinstance(mask, list) and isinstance(k, int) and k < len(mask):
        return mask[k]
    return None


def _diff(b, a, u, bs, as_, path, out, bools=None, in_list=False, world=None, outward=False, r4=True, unk=None, inw=None, away=False,
          shut=False, dflt=()):
    """Names of what differs between before `b` and after `a`. u = after_unknown, bs / as_ = the sensitivity masks (same shape as
    the values, true at a leaf or over a whole subtree). A sensitive subtree is compared as one: no name inside it leaves the plan.
    bools (r0681): {path: [b, a]} for a changed boolean leaf that is known on both sides, not sensitive and not under a list.
    world (r0682): the set of changed paths whose NEW value is open to the whole internet (_open); outward: under an egress rule.
    r4: `world` by the rule of r0684 (dw-tf-changes-4), else by the rule of r0682 (-3). unk (r0684, -4): the set of paths whose new
    value is not known until apply and is, by its NAME, the address of an inbound rule (_UNK_ADDR, _UNK_RULE).
    r0685 (-4): inw = the changed paths that are not under an outward block (away); shut: the object above lets nobody in (_shut),
    so its own addresses open nothing; dflt: the source attributes of a resource that is open when it has none (_DEFAULT_OPEN)."""
    sens = bs is True or as_ is True
    if u is True:
        out.add(path)
        if inw is not None and not away:
            inw.add(path)
        if unk is not None and path and not outward and _unk_in(True, None, path[-1], 0, _unk_under(path)):
            unk.add(path)
        return
    if isinstance(a, dict) and _outward_obj(a):
        outward = away = True
    if not sens and len(path) < ATTR_DEPTH and isinstance(b, dict) and isinstance(a, dict):
        own, own_in = set(), set()
        sh = r4 and _shut(a, u)
        for k in set(b) | set(a) | (set(u) if r4 and isinstance(u, dict) else set()):     # r0684 (-4): a name only the mask of unknowns has
            if not isinstance(k, str) or not k or any(ord(c) < 0x20 or ord(c) == 0x7f for c in k) or len(k) > 256:
                raise GenError("an attribute name that cannot be shown (empty, control characters or over 256)")
            nested = _has_obj(a.get(k)) or _has_obj(b.get(k))
            _diff(b.get(k), a.get(k), _sub(u, k), _sub(bs, k), _sub(as_, k), path + (k,), own, bools, in_list, world,
                  outward or bool(_OUTWARD.search(k)), r4, unk, own_in, away or (nested and bool(_AWAY.search(k))),
                  sh and not _has_obj(a.get(k)))
        out |= own
        if inw is not None:
            inw |= own_in
        # r0684 (d), r0685: this object is an open rule and something of it changed: its own attributes (the port of an azurerm
        # rule is destination_port_range) or anything inside it (the ports of a google firewall are in its `allow` blocks, and
        # deny -> allow is a change of blocks), an outward block inside it left out. The changed names are said, though the open
        # address is the old one. Not said: its own free text (_TEXT_ONLY), when that is a string or nothing on both sides.
        if r4 and world is not None and not outward and own_in and _own_open(a, u, dflt):
            world |= {p for p in own_in if not _just_words(p[len(path)], len(p) - len(path), b, a, u)}
        return
    if not sens and path and isinstance(b, list) and isinstance(a, list) and len(b) == len(a):
        for i in range(len(b)):
            _diff(b[i], a[i], _sub(u, i), _sub(bs, i), _sub(as_, i), path, out, bools, True, world, outward, r4, unk, inw, away, shut)
        return
    if _canon(b) != _canon(a) or _truthy(u) or _canon(_marks(bs)) != _canon(_marks(as_)):
        out.add(path)
        if inw is not None and not away:
            inw.add(path)
        if (world is not None and path and not outward and not shut and (r4 or not sens)
                and _open(a, as_, u, path[-1], 0, r4)):                                       # r0684 (c): sensitive too
            world.add(path)
        if unk is not None and path and not outward and _unk_in(u, a, path[-1], 0, _unk_under(path)):
            unk.add(path)
        if (bools is not None and path and not in_list and not sens and type(b) is bool and type(a) is bool and b != a
                and not _truthy(u) and _marks(bs) is None and _marks(as_) is None):
            bools[path] = [b, a]


def _outward_obj(v):
    """r0682: an object that is an OUTWARD rule (its "direction" Outbound / EGRESS, its "type" egress, its "egress" true)."""
    d, t = v.get("direction"), v.get("type")
    return ((isinstance(d, str) and d.strip().lower() in ("outbound", "egress")) or (isinstance(t, str) and t.strip().lower() == "egress")
            or v.get("egress") is True)


def _just_words(k, steps, b, a, u):
    """r0685 (-4): is the own attribute `k` of an open rule words for people (see _TEXT_ONLY, _LABELS), so that a change of it
    (steps = how deep under the rule the changed path is) is not a change of the rule?"""
    x, y = b.get(k), a.get(k)
    if k in _TEXT_ONLY:
        return steps == 1 and _sub(u, k) is not True and all(v is None or isinstance(v, str) for v in (x, y))
    if k in _LABELS:
        return all(v is None or (isinstance(v, dict) and all(w is None or isinstance(w, str) for w in v.values())) for v in (x, y))
    return False


def _shut(v, um):
    """r0685 (-4): does the object `v` itself say that it lets nobody in (see _VERDICT)? Only what is KNOWN counts: a verdict or a
    `disabled` that is decided at apply shuts nothing."""
    if v.get("disabled") is True and _sub(um, "disabled") is not True:
        return True
    said = [(k, v.get(k)) for k in _VERDICT if v.get(k) is not None or _sub(um, k) is True]
    if any(_sub(um, k) is True or not isinstance(x, str) or x.lower() != "deny" for k, x in said):
        return False
    if said:
        return True
    d = v.get("deny")
    return (isinstance(d, list) and bool(d) and all(isinstance(x, dict) for x in d) and _sub(um, "deny") is not True
            and v.get("allow") in (None, []) and not _truthy(_sub(um, "allow")))


def _default(v, um, names):
    """r0685 (-4): a resource of _DEFAULT_OPEN (names = its source attributes): "open" when it has no source at all (the cloud lets
    everybody in), "maybe" when whether it has one is decided at apply, None when it has one, is outward or lets nobody in."""
    if not names or _outward_obj(v) or _shut(v, um):
        return None
    maybe = False
    for k in names:
        if _sub(um, k) is True:
            maybe = True
        elif v.get(k) not in (None, [], ""):
            return None
    return "maybe" if maybe else "open"


def _world_value(v, key, r4=True):
    """r0682: is this one leaf an address of the whole internet? (key: the attribute name it is under; r4: the rule of r0684)"""
    if not isinstance(v, str) or (not r4 and len(v) > 64):
        return False
    t = v.strip()                # r0684: the limit is on the address, not on the blanks around it
    if not t or len(t) > 64:
        return False
    if (_PREFIX_ATTR if r4 else _PREFIX_ATTR3).search(key or "") and t.lower() in _WORLD_WORDS:
        return True
    try:
        n = ipaddress.ip_network(t, strict=False)
    except ValueError:
        return False
    return n.prefixlen == 0 or (r4 and "/" in t and n.prefixlen < (WORLD_V4_BELOW if n.version == 4 else WORLD_V6_BELOW))


def _end(v):
    """r0684 (b): "first" / "last" when the leaf is the first or the last address of a family, else None."""
    if not isinstance(v, str) or not v.strip() or len(v.strip()) > 64 or "/" in v:
        return None
    try:
        a = ipaddress.ip_address(v.strip())
    except ValueError:
        return None
    return "first" if int(a) == 0 else "last" if int(a) == (1 << a.max_prefixlen) - 1 else None


def _range_keys(v, um):
    """r0684 (b): the names of the attributes of ONE object that together say "from the first address to the last" ([] when not)."""
    ends = {}
    for k, x in v.items():
        if isinstance(k, str) and not _OUTWARD.search(k) and _sub(um, k) is not True and _end(x):
            ends.setdefault(_end(x), []).append(k)
    return sorted(ends["first"] + ends["last"]) if len(ends) == 2 else []


def _has_obj(v):
    return isinstance(v, dict) or (isinstance(v, list) and any(isinstance(x, (dict, list)) for x in v))


def _own_open(v, um, dflt=()):
    """r0684 (d): is the object `v` itself an open rule: one of its OWN attributes (a string or a list of strings, not a nested
    object) lets the whole internet in, or two of them are a whole range? r0685: not when it says itself that it lets nobody in
    (_shut); and a resource of _DEFAULT_OPEN (dflt) without any source is one."""
    if _outward_obj(v) or _shut(v, um):
        return False
    for k, x in v.items():
        if not isinstance(k, str) or _OUTWARD.search(k) or _sub(um, k) is True:
            continue
        if _world_value(x, k):
            return True
        if isinstance(x, list) and any(_world_value(y, k) for i, y in enumerate(x) if _sub(_sub(um, k), i) is not True):
            return True
    return bool(_range_keys(v, um)) or _default(v, um, dflt) == "open"


def _open(v, sm, um, key, depth, r4=True):
    """r0682: does the NEW value `v` (um = its after_unknown mask) let the whole internet in, anywhere inside, outward rules left
    out? An unknown part is not looked at. r0684 (c): a sensitive part IS (sm, the after_sensitive mask, no longer hides it)."""
    if depth > WORLD_DEPTH:
        raise GenError("a value nested deeper than %d (refused, not shortened)" % WORLD_DEPTH)
    if um is True or (sm is True and not r4):
        return False
    if isinstance(v, dict):
        if _outward_obj(v):
            return False
        sh = r4 and _shut(v, um)                 # r0685: its own addresses open nothing; what is nested is judged by itself
        if r4 and not sh and _range_keys(v, um):
            return True
        return any(_open(x, _sub(sm, k), _sub(um, k), k, depth + 1, r4) for k, x in v.items()
                   if isinstance(k, str) and not _OUTWARD.search(k) and not (sh and not _has_obj(x)))
    if isinstance(v, list):
        return any(_open(x, _sub(sm, i), _sub(um, i), key, depth + 1, r4) for i, x in enumerate(v))
    return _world_value(v, key, r4)


def _open_paths(v, sm, um, path, out, depth=0, r4=True):
    """r0682 (create, replace): the paths (3 steps, list indexes dropped) under which the new value lets the whole internet in."""
    if depth > WORLD_DEPTH:
        raise GenError("a value nested deeper than %d (refused, not shortened)" % WORLD_DEPTH)
    if um is True:
        return
    if sm is True:               # r0684 (c): a sensitive subtree is looked at as one; no name inside it leaves the plan
        if r4 and path and _open(v, None, um, path[-1], depth):
            out.add(path)
        return
    if isinstance(v, dict):
        if _outward_obj(v):
            return
        sh = r4 and _shut(v, um)                 # r0685
        for k in _range_keys(v, um) if r4 and not sh else ():          # r0684 (b)
            out.add(path + (k,) if len(path) < ATTR_DEPTH else path)
        for k, x in v.items():
            if not isinstance(k, str) or _OUTWARD.search(k) or (sh and not _has_obj(x)):
                continue
            if len(path) < ATTR_DEPTH:
                _open_paths(x, _sub(sm, k), _sub(um, k), path + (k,), out, depth + 1, r4)
            elif _open(x, _sub(sm, k), _sub(um, k), k, depth + 1, r4):
                out.add(path)
        return
    if isinstance(v, list):
        for i, x in enumerate(v):
            _open_paths(x, _sub(sm, i), _sub(um, i), path, out, depth + 1, r4)
        return
    if path and _world_value(v, path[-1], r4):
        out.add(path)


def _unk_under(path):
    """r0684 (-4): is a step ABOVE the last one of `path` the name of addresses (_UNK_ADDR)?"""
    return any(_UNK_ADDR.search(s) for s in path[:-1])


def _unk_in(um, v, key, depth, under=False):
    """r0684 (-4): is anything inside the after_unknown mask `um` (v = the new value beside it, where known) an unknown inbound
    address by its NAME: its own name is of _UNK_ADDR or _UNK_RULE, or a name above it is of _UNK_ADDR (under)? key: the attribute
    name this node is under (a list keeps the name of its attribute). Outward rules are left out."""
    if depth > WORLD_DEPTH:
        raise GenError("a value nested deeper than %d (refused, not shortened)" % WORLD_DEPTH)
    if isinstance(v, dict) and _outward_obj(v):
        return False
    if um is True:
        return under or bool(_UNK_ADDR.search(key or "") or _UNK_RULE.search(key or ""))
    under = under or bool(_UNK_ADDR.search(key or ""))
    if isinstance(um, dict):
        return any(_unk_in(m, _sub(v, k), k, depth + 1, under) for k, m in um.items() if isinstance(k, str) and not _OUTWARD.search(k))
    if isinstance(um, list):
        return any(_unk_in(m, _sub(v, i), key, depth + 1, under) for i, m in enumerate(um))
    return False


def _unk_paths(um, v, sm, path, out, depth=0):
    """r0684 (-4; create, replace): the paths (3 steps, list indexes dropped) of the new values that are not known until apply and
    are, by name, the addresses of an inbound rule. A sensitive subtree is named as one (no name inside it leaves the plan)."""
    if depth > WORLD_DEPTH:
        raise GenError("a value nested deeper than %d (refused, not shortened)" % WORLD_DEPTH)
    if isinstance(v, dict) and _outward_obj(v):
        return
    if um is True or sm is True or len(path) >= ATTR_DEPTH:
        if path and _unk_in(um, v, path[-1], depth, _unk_under(path)):
            out.add(path)
        return
    if isinstance(um, dict):
        for k, m in um.items():
            if isinstance(k, str) and not _OUTWARD.search(k):
                _unk_paths(m, _sub(v, k), _sub(sm, k), path + (k,), out, depth + 1)
    elif isinstance(um, list):
        for i, m in enumerate(um):
            _unk_paths(m, _sub(v, i), _sub(sm, i), path, out, depth + 1)


def _world_of(ch, t, what, r4=True, unknown=False, computed=(), dflt=()):
    """r0682: sorted names of `world` for a create or replace (an update gets them from _diff). unknown (r0684, -4): the names of
    `unknown` instead; computed: the top names left out of them (_computed_rules)."""
    if _OUTWARD.search(t) or _ROUTE.search(t) or (unknown and _NETDEF.search(t)):
        return []
    a = ch.get("after")
    if not isinstance(a, dict):
        return []
    out = set()
    if unknown:
        _unk_paths(ch.get("after_unknown"), a, ch.get("after_sensitive"), (), out)
        out -= {(k,) for k in computed}
        if _default(a, ch.get("after_unknown"), dflt) == "maybe":       # r0685: whether it has a source at all is decided at apply
            out |= {(k,) for k in dflt if _sub(ch.get("after_unknown"), k) is True}
    else:
        _open_paths(a, ch.get("after_sensitive"), ch.get("after_unknown"), (), out, 0, r4)
        if r4 and _default(a, ch.get("after_unknown"), dflt) == "open":  # r0685: no source = everybody
            out.add((dflt[0],))
    names = sorted(".".join(p) for p in out)
    for n in names:
        if not isinstance(n, str) or any(not s or len(s) > 256 for s in n.split(".")):
            raise GenError("%s: an attribute name that cannot be shown" % what)
        _addr(n, "%s.%s" % (what, "unknown" if unknown else "world"))
    if len(names) > MAX_ATTRS:
        raise GenError("%s: more than %d %s attributes (refused, not shortened)" % (what, MAX_ATTRS, "unknown" if unknown else "open"))
    return names


def _truthy(mask):
    """Is anything marked true inside a mask (after_unknown of a subtree that is compared as one)?"""
    if mask is True:
        return True
    if isinstance(mask, dict):
        return any(_truthy(v) for v in mask.values())
    if isinstance(mask, list):
        return any(_truthy(v) for v in mask)
    return False


def _marks(mask):
    """A sensitivity mask without its false / empty parts, so that {} and {"x": false} and false compare equal."""
    if mask is True:
        return True
    if isinstance(mask, dict):
        d = {k: _marks(v) for k, v in mask.items()}
        return {k: v for k, v in d.items() if v} or None
    if isinstance(mask, list):
        l = [_marks(v) for v in mask]
        return l if any(l) else None
    return None


def _attrs(ch, what, t="", r4=True, dflt=()):
    """-> (sorted attribute names, {name: [before, after]} of the changed booleans that may be shown, sorted names of `world`,
    sorted names of `unknown`)."""
    b, a = ch.get("before"), ch.get("after")
    if not isinstance(b, dict) or not isinstance(a, dict):
        raise GenError("%s: an update without before and after objects" % what)
    out, bools, world, unk = set(), {}, set(), set()
    away = bool(_OUTWARD.search(t) or _ROUTE.search(t))
    _diff(b, a, ch.get("after_unknown"), ch.get("before_sensitive"), ch.get("after_sensitive"), (), out, bools,
          world=world, outward=away, r4=r4, unk=None if _NETDEF.search(t) else unk, inw=set(), away=away, dflt=dflt if r4 else ())
    if r4 and not away and _default(a, ch.get("after_unknown"), dflt) == "maybe":             # r0685
        unk |= {(k,) for k in dflt if _sub(ch.get("after_unknown"), k) is True}
    out.discard(())
    names = sorted(".".join(p) for p in out)
    if len(names) > MAX_ATTRS:
        raise GenError("%s: more than %d changed attributes (refused, not shortened)" % (what, MAX_ATTRS))
    return names, {".".join(p): v for p, v in bools.items()}, sorted(".".join(p) for p in world if p), sorted(".".join(p) for p in unk if p)


def entries(plan, fmt=None):
    """The `terraform show -json` object of a SAVED plan -> sorted list of resource entries (dicts). Raises GenError."""
    return document(plan, fmt)["resources"]


def document(plan, fmt=None):
    """The `terraform show -json` object of a SAVED plan -> {"format", "resources"[, "reads", "plan_reads"]}. Raises GenError."""
    fmt = fmt or FORMAT
    if fmt == FORMAT4:
        raise GenError(NOT_WRITTEN)
    if fmt not in WRITTEN:
        raise GenError("format %r: %s" % (fmt, " or ".join(WRITTEN)))
    two = fmt in RICH
    three = fmt in WORLDED
    four = fmt in UNKNOWNED               # the rule of r0684 / r0685 (the name "four" is from the time it was written as -4)
    if not isinstance(plan, dict):
        raise GenError("not a JSON object")
    fv = plan.get("format_version")
    if not isinstance(fv, str) or fv.split(".")[0] != "1":
        raise GenError("format_version %r: only 1.x is known" % (fv,))
    if plan.get("errored") is True:
        raise GenError("the plan errored: nothing to approve")
    if "resource_changes" not in plan and "planned_values" not in plan:
        raise GenError("not the JSON of a plan (no resource_changes, no planned_values): `terraform show -json` of a state?")
    rc = plan.get("resource_changes") or []
    if not isinstance(rc, list) or len(rc) > MAX_RESOURCES:
        raise GenError("resource_changes: a list of at most %d" % MAX_RESOURCES)
    # r0678 adversary: provider actions run during apply are not resource changes. A plan that carries them would be applied with
    # nothing about them in the list, so it is refused (dw-tf-changes-1 has no entry for them); an absent or empty list hides nothing
    ai = plan.get("action_invocations")
    if ai is not None and (not isinstance(ai, list) or ai):
        raise GenError("action_invocations: this plan invokes provider actions during apply; changes.json cannot list them (refused, not hidden)")
    prov, cdata, exprs = _config(plan) if two else ({}, [], {})
    out, seen, reads, read_keys = [], set(), {}, set()
    for i, r in enumerate(rc):
        if not isinstance(r, dict) or not isinstance(r.get("change"), dict):
            raise GenError("resource_changes[%d]: an object with change" % i)
        mode = r.get("mode", "managed")
        if mode == "data":
            if not two:
                continue
            acts = r["change"].get("actions")
            if acts == ["read"]:                 # read during apply: its inputs are not known at plan, or a dependency changes
                addr = _addr(r.get("address"), "resource_changes[%d].address" % i)
                t = r.get("type")
                if not isinstance(t, str) or not _TYPE.fullmatch(t) or not isinstance(r.get("name"), str):
                    raise GenError("resource_changes[%d]: type and name of a data source" % i)
                if addr in reads:
                    raise GenError("resource_changes: %s listed twice" % addr)
                reads[addr] = {"address": addr, "type": t}
                read_keys.add((_modpath(r.get("module_address"), "resource_changes[%d].module_address" % i), t, r["name"]))
            elif acts not in (["no-op"], ["delete"]):       # a data source leaving the state runs nothing
                raise GenError("resource_changes[%d]: a data source with actions %r (refused, not skipped)" % (i, acts))
            continue
        if mode != "managed":
            raise GenError("resource_changes[%d].mode %r: managed or data" % (i, mode))
        ch = r["change"]
        act = _action(ch.get("actions"), ch)
        e = {"address": _addr(r.get("address"), "resource_changes[%d].address" % i)}
        t = r.get("type")
        if not isinstance(t, str) or not _TYPE.fullmatch(t):
            raise GenError("resource_changes[%d].type: [a-z0-9_]{1,128}" % i)
        e["type"] = t
        if r.get("deposed") is not None:
            if not isinstance(r["deposed"], str) or not _KEY.fullmatch(r["deposed"]):
                raise GenError("resource_changes[%d].deposed: printable ASCII 1..64" % i)
            e["deposed"] = r["deposed"]
        prev = r.get("previous_address")
        if prev is not None and prev != e["address"]:
            e["from"] = _addr(prev, "resource_changes[%d].previous_address" % i)
        if ch.get("importing") is not None:
            e["import"] = True
        if act is None:
            if "from" in e:
                act = "move"
            elif e.get("import"):
                act = "import"
                del e["import"]
            else:
                continue
        e["action"] = act
        inert = four and (r.get("provider_name"), t) in _INERT
        dflt = _DEFAULT_OPEN.get((r.get("provider_name"), t), ()) if four else ()
        if two and act == "update":
            e["attrs"], bl, wd, un = _attrs(ch, "resource_changes[%d]" % i, t, four, dflt)
            if inert:
                wd, un = [], []
            if bl:
                e["bools"] = bl
            if three and wd:
                e["world"] = wd
            if four and un:
                e["unknown"] = un
        if three and act in ("create", "replace") and not inert:
            wd = _world_of(ch, t, "resource_changes[%d]" % i, four, dflt=dflt)
            if wd:
                e["world"] = wd
            comp = _computed_rules(r, ch, t, exprs, "resource_changes[%d]" % i) if four and act == "create" else ()
            un = _world_of(ch, t, "resource_changes[%d]" % i, unknown=True, computed=comp, dflt=dflt) if four else []
            if un:
                e["unknown"] = un
        if two and act in RUNS_PROVISIONERS:
            if not isinstance(r.get("name"), str):
                raise GenError("resource_changes[%d].name: a string" % i)
            ps = prov.get((_modpath(r.get("module_address"), "resource_changes[%d].module_address" % i), t, r["name"]))
            if ps:
                e["provisioners"] = list(ps)
        k = (e["address"], e.get("deposed", ""))
        if k in seen:
            raise GenError("resource_changes: %s listed twice" % e["address"])
        seen.add(k)
        out.append(e)
    out.sort(key=lambda x: (x["address"], x.get("deposed", "")))
    if not two:
        return {"format": fmt, "resources": out}
    pr = {}
    for path, t, name in cdata:
        if (path, t, name) not in read_keys:
            addr = "".join("module.%s." % m for m in path) + "data.%s.%s" % (t, name)
            pr[addr] = {"address": _addr(addr, "configuration"), "type": t}
    return {"format": fmt, "resources": out, "reads": [reads[k] for k in sorted(reads)], "plan_reads": [pr[k] for k in sorted(pr)]}


def encode_doc(doc):
    """The canonical bytes of changes.json for a document (as document() or parse_doc() give it)."""
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def encode(resources, fmt=FORMAT1, reads=(), plan_reads=()):
    """The canonical bytes for a list of resource entries; dw-tf-changes-1 unless told (the call r0678 knew)."""
    d = {"format": fmt, "resources": resources}
    if fmt in RICH:
        d.update(reads=list(reads), plan_reads=list(plan_reads))
    return encode_doc(d)


def changes_bytes(plan, fmt=None):
    """`terraform show -json` object -> the bytes of changes.json."""
    return encode_doc(document(plan, fmt))


def changes_of_json_bytes(raw, fmt=None):
    """The raw output of `terraform show -json` -> the bytes of changes.json."""
    try:
        plan = json.loads(raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw)
    except (ValueError, UnicodeDecodeError) as e:
        raise GenError("not JSON: %s" % e)
    return changes_bytes(plan, fmt)


def format_of(raw):
    """The "format" member a changes.json declares, or None when it is not readable JSON with one."""
    try:
        d = json.loads(bytes(raw).decode("ascii"))
    except (ValueError, UnicodeDecodeError, TypeError):
        return None
    return d.get("format") if isinstance(d, dict) and isinstance(d.get("format"), str) else None


def _reads(lst, what, prefix_data):
    if not isinstance(lst, list) or len(lst) > MAX_RESOURCES:
        raise GenError("changes.json: %s: a list of at most %d" % (what, MAX_RESOURCES))
    for i, e in enumerate(lst):
        if not isinstance(e, dict) or set(e) != {"address", "type"} or not isinstance(e["type"], str) or not _TYPE.fullmatch(e["type"]):
            raise GenError("changes.json: %s[%d] members" % (what, i))
        _addr(e["address"], "%s[%d].address" % (what, i))
    keys = [e["address"] for e in lst]
    if any(not a < b for a, b in zip(keys, keys[1:])):
        raise GenError("changes.json: %s not strictly ascending by address" % what)


def parse_doc(raw, formats=FORMATS):
    """changes.json bytes -> {"format", "resources"[, "reads", "plan_reads"]}, ONLY when the bytes are canonical (what encode_doc()
    would write for them) and the format is one of `formats`. Raises GenError; a format this reader was not asked for is refused by
    name."""
    if not isinstance(raw, (bytes, bytearray)):
        raise GenError("changes.json: bytes")
    try:
        d = json.loads(bytes(raw).decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        raise GenError("changes.json: not ASCII JSON")
    if not isinstance(d, dict) or not isinstance(d.get("format"), str):
        raise GenError("changes.json: not %s" % " or ".join(formats))
    fmt = d["format"]
    if fmt not in formats or fmt not in FORMATS:
        raise GenError("changes.json: format %r is not accepted here (%s)" % (fmt[:64], " or ".join(formats)))
    two = fmt in RICH
    three = fmt in WORLDED
    four = fmt in UNKNOWNED
    if set(d) != ({"format", "resources", "reads", "plan_reads"} if two else {"format", "resources"}) or not isinstance(d["resources"], list):
        raise GenError("changes.json: members of %s" % fmt)
    if len(d["resources"]) > MAX_RESOURCES:
        raise GenError("changes.json: more than %d resources" % MAX_RESOURCES)
    allowed = ({"address", "action", "type", "deposed", "from", "import"} | ({"attrs", "bools", "provisioners"} if two else set())
               | ({"world"} if three else set()) | ({"unknown"} if four else set()))
    for i, e in enumerate(d["resources"]):
        if not isinstance(e, dict) or not {"address", "action", "type"} <= set(e) or set(e) - allowed:
            raise GenError("changes.json: resources[%d] members" % i)
        _addr(e["address"], "resources[%d].address" % i)
        if e["action"] not in ACTIONS or not isinstance(e["type"], str) or not _TYPE.fullmatch(e["type"]):
            raise GenError("changes.json: resources[%d] action or type" % i)
        if "deposed" in e and not (isinstance(e["deposed"], str) and _KEY.fullmatch(e["deposed"])):
            raise GenError("changes.json: resources[%d].deposed" % i)
        if "from" in e:
            _addr(e["from"], "resources[%d].from" % i)
        if "import" in e and e["import"] is not True:
            raise GenError("changes.json: resources[%d].import" % i)
        if two:
            if ("attrs" in e) != (e["action"] == "update"):
                raise GenError("changes.json: resources[%d].attrs: present exactly for an update" % i)
            if "attrs" in e:
                at = e["attrs"]
                if not isinstance(at, list) or len(at) > MAX_ATTRS or any(not isinstance(x, str) for x in at):
                    raise GenError("changes.json: resources[%d].attrs" % i)
                for x in at:
                    _addr(x, "resources[%d].attrs" % i)
                if any(not a < b for a, b in zip(at, at[1:])):
                    raise GenError("changes.json: resources[%d].attrs not sorted or one twice" % i)
            if "bools" in e:
                bl = e["bools"]
                if (not isinstance(bl, dict) or not bl or e["action"] != "update" or any(k not in e["attrs"] for k in bl)
                        or any(not isinstance(v, list) or len(v) != 2 or any(type(x) is not bool for x in v) or v[0] == v[1]
                               for v in bl.values())):
                    raise GenError("changes.json: resources[%d].bools: {changed attribute: [before, after]}, two different booleans" % i)
            for m in ("world", "unknown"):      # r0682: world, -3 and -4; r0684: unknown, -4 only (elsewhere refused by the members above)
                if m not in e:
                    continue
                wd = e[m]
                if (e["action"] not in HAS_AFTER or not isinstance(wd, list) or not 1 <= len(wd) <= MAX_ATTRS
                        or any(not isinstance(x, str) for x in wd) or any(not a < b for a, b in zip(wd, wd[1:]))
                        or (e["action"] == "update" and any(x not in e["attrs"] for x in wd))):
                    raise GenError("changes.json: resources[%d].%s: sorted attribute names of a create, update or replace "
                                   "(of an update: among its attrs)" % (i, m))
                for x in wd:
                    _addr(x, "resources[%d].%s" % (i, m))
            if "provisioners" in e:
                ps = e["provisioners"]
                if (e["action"] not in RUNS_PROVISIONERS or not isinstance(ps, list) or not 1 <= len(ps) <= MAX_PROVISIONERS
                        or any(not isinstance(x, str) or not _PROV.fullmatch(x) for x in ps)):
                    raise GenError("changes.json: resources[%d].provisioners" % i)
    if two:
        _reads(d["reads"], "reads", True)
        _reads(d["plan_reads"], "plan_reads", True)
    if encode_doc(d) != bytes(raw):
        raise GenError("changes.json: not in canonical form (sorted, compact, ASCII, one newline)")
    keys = [(e["address"], e.get("deposed", "")) for e in d["resources"]]
    if any(not a < b for a, b in zip(keys, keys[1:])):
        raise GenError("changes.json: resources not strictly ascending by (address, deposed), or an address twice")
    return d


def parse(raw, formats=FORMATS):
    """changes.json bytes -> the list of resource entries (either format), ONLY when the bytes are canonical. Raises GenError."""
    return parse_doc(raw, formats)["resources"]


def show_json(plan_path, terraform="terraform", env=None):
    """Run `terraform show -json PLAN` -> its stdout bytes. Raises GenError."""
    try:
        r = subprocess.run([terraform, "show", "-json", "-no-color", plan_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=300, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise GenError("%s show -json: %s" % (terraform, e))
    if r.returncode != 0:
        raise GenError("%s show -json exited %d: %s" % (terraform, r.returncode, r.stderr.decode("utf-8", "replace").strip()[-500:]))
    return r.stdout


def main(argv=None):
    p = argparse.ArgumentParser(prog="deus-witness-tf-changes", description="changes.json (dw-tf-changes-5) of a saved terraform plan")
    p.add_argument("plan_json", nargs="?", help="output of `terraform show -json tfplan` (a file, or - for stdin)")
    p.add_argument("--plan", help="the saved plan file: run `terraform show -json` on it here")
    p.add_argument("--terraform", default=os.environ.get("DW_TERRAFORM") or "terraform", help="terraform binary (with --plan)")
    p.add_argument("-o", "--out", help="write changes.json here (default: stdout)")
    p.add_argument("--check", help="compare with this changes.json instead of writing: exit 0 equal, 1 different "
                                   "(rebuilt in the format that file declares)")
    p.add_argument("--format", choices=("1", "2", "3", "4", "5"), help="dw-tf-changes-1, -2, -3 or -5 (default 5; with --check: the format of "
                                                                       "that file; 4 is refused: two rules wrote that name)")
    a = p.parse_args(sys.argv[1:] if argv is None else argv)
    if bool(a.plan) == bool(a.plan_json):
        p.print_usage(sys.stderr)
        print("deus-witness-tf-changes: give PLAN_JSON or --plan, one of them", file=sys.stderr)
        return 64
    fmt = {"1": FORMAT1, "2": FORMAT2, "3": FORMAT3, "4": FORMAT4, "5": FORMAT5, None: None}[a.format]
    have = None
    if a.check:
        try:
            with open(a.check, "rb") as f:
                have = f.read()
        except OSError as e:
            print("deus-witness-tf-changes: %s" % e, file=sys.stderr)
            return EXIT_ERROR
        declared = format_of(have)
        if fmt is None and declared in FORMATS:
            fmt = declared                     # an approval of a -1 file is checked against the -1 bytes of the plan, as before
    try:
        if a.plan:
            raw = show_json(a.plan, a.terraform)
        elif a.plan_json == "-":
            raw = sys.stdin.buffer.read()
        else:
            with open(a.plan_json, "rb") as f:
                raw = f.read()
        out = changes_of_json_bytes(raw, fmt)
    except (GenError, OSError) as e:
        print("deus-witness-tf-changes: %s" % e, file=sys.stderr)
        return EXIT_ERROR
    if a.check:
        if have != out:
            print("DIFFERS: %s is not the changes.json of this plan (sha256 %s, the plan gives %s)"
                  % (a.check, hashlib.sha256(have).hexdigest(), hashlib.sha256(out).hexdigest()))
            return EXIT_DIFFERS
        print("SAME: %s sha256 %s (%s)" % (a.check, hashlib.sha256(out).hexdigest(), fmt or FORMAT))
        return EXIT_OK
    if a.out:
        with open(a.out, "wb") as f:
            f.write(out)
    else:
        sys.stdout.buffer.write(out)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
