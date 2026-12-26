"""Guest-user exposure checks. Each check reads the Org model and yields Findings."""
from __future__ import annotations

import itertools
import re
from dataclasses import dataclass

from . import model as m

SF_BLOG = "https://www.salesforce.com/blog/protecting-your-data-essential-actions-to-secure-experience-cloud-guest-user-access/"
SF_GUIDE = "https://developer.salesforce.com/docs/platform/communities-dev/guide/communities-dev-security-guest-user-guidelines.html"

SEVERITY_ORDER = {"高": 0, "中": 1, "情報": 2}


@dataclass
class Finding:
    check_id: str
    severity: str  # 高 / 中 / 情報
    title: str
    target: str
    detail: str
    fix: str
    source: str
    path: str


DANGEROUS_USER_PERMS = {
    "ViewAllData": "全データの参照",
    "ModifyAllData": "全データの変更",
    "ViewAllUsers": "全ユーザーの参照",
    "ViewSetup": "設定・定義の参照",
    "ManageUsers": "ユーザーの管理",
    "AuthorApex": "Apexの作成",
    "CustomizeApplication": "アプリケーションのカスタマイズ",
}

SENSITIVE_FIELD = re.compile(
    r"(e-?mail|phone|fax|birth|street|city|postal|zip|address|ssn|mynumber|my_number|bank|salary|income|"
    r"メール|電話|住所|生年月日|誕生|口座|マイナンバー|年収)",
    re.IGNORECASE,
)

OPEN_EXTERNAL = {"Read", "ReadWrite", "ReadWriteTransfer", "FullAccess", "ReadSelect"}


def g01_api_enabled(org: m.Org):
    for p in org.guest_profiles:
        if "ApiEnabled" in p.user_permissions:
            yield Finding("G01", "高", "ゲストプロファイルで「API有効」がオン", p.name,
                          "ログインしていない訪問者がAPI経由でデータを取りに行ける入口になります。",
                          "ゲストプロファイルのシステム権限で「API有効」を外す。サイト設定の「ゲストユーザーに公開APIへのアクセスを許可」も確認する。",
                          SF_BLOG, p.path)


def g02_object_perms(org: m.Org):
    for p in org.guest_profiles:
        for obj, perms in sorted(p.object_permissions.items()):
            strong = [k for k in ("allowEdit", "allowDelete", "viewAllRecords", "modifyAllRecords") if perms.get(k)]
            if strong:
                yield Finding("G02", "情報", "ゲストに今は付けられないオブジェクト権限が残っている", f"{p.name} / {obj}",
                              f"付いている権限: {', '.join(strong)}。今の Salesforce ではゲストにこれらの権限を付けられないため、"
                              "古いメタデータか異常値と考えられます。",
                              "メタデータから編集・削除・すべて参照・すべて変更を外し、ゲストには参照と作成のうち必要なものだけを残す。",
                              SF_BLOG, p.path)
            elif perms.get("allowCreate"):
                yield Finding("G02", "情報", "ゲストにレコード作成権限", f"{p.name} / {obj}",
                              "問い合わせフォームなどで必要な場合があります。用途があるか確認してください。",
                              "不要なら作成権限を外す。必要なら作成後に本人以外が読めないことを確かめる。",
                              SF_BLOG, p.path)


def g03_external_owd(org: m.Org):
    if not org.guest_profiles and not org.networks:
        return
    for obj, (model, path) in sorted(org.external_sharing.items()):
        if model in OPEN_EXTERNAL:
            yield Finding("G03", "情報", "外部ユーザー向けの既定アクセスが「非公開」でない", obj,
                          f"externalSharingModel = {model}。ログインした外部ユーザー向けの設定で、ゲストに直接は効きません。",
                          "共有設定で「デフォルトの外部アクセス」を非公開にし、必要な分だけ共有ルールで開ける。",
                          SF_BLOG, path)


# Fields every record of a standard or custom object has a value in.
ALWAYS_SET_FIELDS = {"Id", "Name", "LastName", "OwnerId", "CreatedDate", "CreatedById",
                     "LastModifiedDate", "LastModifiedById", "SystemModstamp"}
MAX_UNKNOWN_CRITERIA = 12  # beyond this the brute-force check gives up and treats the rule as narrowed


def _always_true(item: tuple[str, str, str]) -> bool:
    """A criterion like 'Name not equal to blank' holds for every record."""
    field_name, operation, value = item
    return operation == "notEqual" and value == "" and field_name in ALWAYS_SET_FIELDS


class _FilterParser:
    """Evaluates a sharing-rule booleanFilter such as '(1 OR 2) AND NOT 3' for one assignment."""

    def __init__(self, tokens: list[str], values: dict[int, bool]):
        self.tokens, self.values, self.pos = tokens, values, 0

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self._peek()
        if tok is None:
            raise ValueError("unexpected end of filter")
        self.pos += 1
        return tok

    def parse(self) -> bool:
        result = self._or()
        if self._peek() is not None:
            raise ValueError("trailing tokens in filter")
        return result

    def _or(self) -> bool:
        result = self._and()
        while self._peek() == "OR":
            self._take()
            right = self._and()
            result = result or right
        return result

    def _and(self) -> bool:
        result = self._not()
        while self._peek() == "AND":
            self._take()
            right = self._not()
            result = result and right
        return result

    def _not(self) -> bool:
        tok = self._take()
        if tok == "NOT":
            return not self._not()
        if tok == "(":
            result = self._or()
            if self._take() != ")":
                raise ValueError("missing closing parenthesis")
            return result
        if tok.isdigit() and int(tok) in self.values:
            return self.values[int(tok)]
        raise ValueError(f"unknown token {tok}")


def matches_every_record(items: list[tuple[str, str, str]], boolean_filter: str) -> bool:
    """True when the rule's criteria hold whatever the record, so the rule shares the whole object."""
    if not items:
        return True
    always = {i for i, item in enumerate(items, 1) if _always_true(item)}
    if not always:
        return False
    expr = boolean_filter or " AND ".join(str(i) for i in range(1, len(items) + 1))
    tokens = re.findall(r"\d+|AND|OR|NOT|\(|\)", expr.upper())
    unknown = [i for i in range(1, len(items) + 1) if i not in always]
    if len(unknown) > MAX_UNKNOWN_CRITERIA:
        return False
    try:
        for combo in itertools.product((False, True), repeat=len(unknown)):
            values = {i: True for i in always} | dict(zip(unknown, combo, strict=True))
            if not _FilterParser(tokens, values).parse():
                return False
    except ValueError:
        return False
    return True


def _describe_criteria(items: list[tuple[str, str, str]]) -> str:
    return ", ".join(f"{f} {op} {v!r}" for f, op, v in items)


def g04_guest_rules(org: m.Org):
    for r in org.guest_rules:
        items = r["items"]
        broad = matches_every_record(items, r["booleanFilter"])
        readers = [p.name for p in org.guest_profiles if _can_read_object(p, r["object"])]
        if not items:
            detail = "条件のない共有ルールです。対象オブジェクトの全レコードがゲストに見えるおそれがあります。"
        elif broad:
            detail = (f"条件 {len(items)} 件（{_describe_criteria(items)}）は、すべてのレコードに当てはまります。"
                      "対象オブジェクトの全レコードがゲストに見えるおそれがあります。")
        else:
            detail = f"条件 {len(items)} 件で公開しています。公開してよいレコードだけに絞れているか確認してください。"
        if broad and readers:
            severity = "高"
            detail += f"ゲストのプロファイル（{', '.join(readers)}）に {r['object']} の参照権限もあります。"
        elif broad:
            severity = "中"
            detail += f"今はゲストのプロファイルに {r['object']} の参照権限がありませんが、付けると全レコードが見えます。"
        else:
            severity = "情報"
        yield Finding("G04", severity, "ゲストユーザー共有ルールでレコードを公開",
                      f"{r['object']} / {r['name']}", detail,
                      "共有ルールの条件を見直し、公開してよい項目だけをゲストの項目レベルセキュリティで許可する。",
                      SF_BLOG, r["path"])


def _can_read_object(profile, object_name: str) -> bool:
    perms = profile.object_permissions.get(object_name, {})
    return perms.get("allowRead", False) or perms.get("viewAllRecords", False)


def _object_readable(profile, field_name: str) -> bool:
    return _can_read_object(profile, field_name.split(".", 1)[0])


def g05_sensitive_fields(org: m.Org):
    for p in org.guest_profiles:
        # 項目の参照権限があっても、オブジェクトの参照権限がなければゲストには見えない
        hits = sorted(f for f in p.readable_fields
                      if SENSITIVE_FIELD.search(f.split(".", 1)[-1]) and _object_readable(p, f))
        if hits:
            yield Finding("G05", "中", "ゲストが個人情報らしい項目を参照できる", p.name,
                          "参照可: " + ", ".join(hits),
                          "項目レベルセキュリティでゲストの参照を外す。表示が必要な場合は公開範囲と同意を確認する。",
                          SF_BLOG, p.path)


def g06_apex(org: m.Org):
    for p in org.guest_profiles:
        for cname in sorted(p.classes):
            cls = org.classes.get(cname)
            if cls is None:
                yield Finding("G06", "情報", "ゲストに公開したApexクラス（ソースなし）", f"{p.name} / {cname}",
                              "クラスのソースが入力に含まれていないため点検できません。",
                              "クラスのソースを含めて再実行する。", SF_GUIDE, p.path)
                continue
            mode = m.sharing_mode(cls.body)
            methods = m.aura_methods(cls.body)
            id_methods = [n for n, params in methods if m.takes_record_id(params)]
            touches = m.has_soql_or_dml(cls.body)
            enforced = m.enforces_user_access(cls.body)
            if mode == "without" and id_methods and touches and not enforced:
                yield Finding("G06", "高", "ゲスト向けApexが共有ルールを無視し、ID指定でレコードを扱う",
                              f"{p.name} / {cname}",
                              f"without sharing。IDを受け取るメソッド: {', '.join(id_methods)}。WITH USER_MODE等の利用者権限の強制なし。",
                              "ID指定の照会をやめ、作成時に渡した暗号化トークンで本人のレコードか確かめる。または with sharing と WITH USER_MODE にする。",
                              SF_GUIDE, cls.path)
            elif mode in ("without", "none") and touches:
                label = "without sharing" if mode == "without" else "共有キーワードなし"
                yield Finding("G06", "中", "ゲスト向けApexの共有モードを要確認", f"{p.name} / {cname}",
                              f"{label}でデータを読み書きしています。" + ("利用者権限の強制あり。" if enforced else "利用者権限の強制なし。"),
                              "意図した場合を除き with sharing にする。システム権限で動かす場合はトークンで対象レコードを確かめる。",
                              SF_GUIDE, cls.path)


def g07_flows(org: m.Org):
    for p in org.guest_profiles:
        for fname in sorted(p.flows):
            fl = org.flows.get(fname)
            if fl is None:
                continue
            if fl.run_mode == "SystemModeWithSharing":
                yield Finding("G07", "中", "ゲストがオブジェクト権限と項目レベルセキュリティを見ないフローを実行できる",
                              f"{p.name} / {fname}",
                              "runInMode = SystemModeWithSharing。共有ルールは守りますが、ゲストのオブジェクト権限と"
                              "項目レベルセキュリティは確かめずにレコードを読み書きします。",
                              "ゲストのプロファイルで許した範囲だけを扱うなら、実行モードを既定（ユーザーモード）にする。",
                              SF_GUIDE, fl.path)
                continue
            if fl.run_mode != "SystemModeWithoutSharing":
                continue
            fix = "フローの実行モードを見直し、ゲストが触れるレコードを入力値だけで決めないようにする。"
            driven = fl.elements_driven_by_input()
            if driven:
                used = ", ".join(f"{e.name}（{e.kind} / {e.obj}、入力: {', '.join(sorted(e.refs & fl.input_vars))}）"
                                 for e in driven)
                yield Finding("G07", "高", "ゲスト向けフローが共有ルールを無視し、入力で指定したレコードを扱う",
                              f"{p.name} / {fname}",
                              f"runInMode = SystemModeWithoutSharing。入力変数で対象を決める要素: {used}",
                              fix, SF_GUIDE, fl.path)
            else:
                yield Finding("G07", "中", "ゲストが共有ルールを無視するフローを実行できる", f"{p.name} / {fname}",
                              "runInMode = SystemModeWithoutSharing", fix, SF_GUIDE, fl.path)


def g08_site_settings(org: m.Org):
    for name, path, root in org.networks:
        if m._true(root, "enableGuestMemberVisibility"):
            yield Finding("G08", "中", "ゲストがサイトのメンバーを見られる", name,
                          "enableGuestMemberVisibility = true",
                          "不要ならオフ。必要なら「個人情報マスキング（EPIM）」に機微な項目を追加する。",
                          SF_BLOG, path)
        if m._true(root, "selfRegistration"):
            yield Finding("G08", "情報", "自己登録が有効", name, "selfRegistration = true",
                          "不要ならオフ。必要なら最も制限の強いプロファイルとメール確認を使う。",
                          SF_BLOG, path)
        if m._true(root, "enableGuestFileAccess"):
            yield Finding("G08", "情報", "ゲストがサイトに共有されたファイルを見られる", name,
                          "enableGuestFileAccess = true", "公開してよいファイルだけか確認する。", SF_BLOG, path)


def g09_visibility(org: m.Org):
    if org.sharing_settings is None:
        return
    path, root = org.sharing_settings
    for tag, label, note in (
            ("enablePortalUserVisibility", "ポータルユーザーの表示",
             "ゲストへの効き方は、組織で確かめてください。"),
            ("enableCommunityUserVisibility", "サイトユーザーの表示",
             "API 47.0 以降に作った組織では、この設定はゲストに効きません。")):
        if m._true(root, tag):
            yield Finding("G09", "情報", f"共有設定の「{label}」がオン", tag, f"{tag} = true。{note}",
                          "共有設定でこのチェックを外す。", SF_BLOG, path)


def g10_dangerous_perms(org: m.Org):
    for p in org.guest_profiles:
        bad = sorted(perm for perm in p.user_permissions if perm in DANGEROUS_USER_PERMS)
        if bad:
            yield Finding("G10", "高", "ゲストプロファイルに強いシステム権限", p.name,
                          "付いている権限: " + ", ".join(f"{b}（{DANGEROUS_USER_PERMS[b]}）" for b in bad),
                          "ゲストプロファイルからこれらの権限を外す。", SF_BLOG, p.path)


ALL_CHECKS = [g01_api_enabled, g02_object_perms, g03_external_owd, g04_guest_rules, g05_sensitive_fields,
              g06_apex, g07_flows, g08_site_settings, g09_visibility, g10_dangerous_perms]

# Settings this tool cannot see in metadata; listed in every report for a manual check.
MANUAL_CHECKS = [
    "サイト設定「ゲストユーザーに公開APIへのアクセスを許可」がオフか（Setup > すべてのサイト。このツールでは自動判定していません）",
    "ゲストに割り当てた権限セットがないか（入力にユーザー割り当ては含まれません）",
    "Aura イベント監視のログに、公開していないオブジェクトへの照会がないか",
]


def run(org: m.Org) -> list[Finding]:
    out = [f for check in ALL_CHECKS for f in check(org)]
    out.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.check_id, f.target))
    return out
