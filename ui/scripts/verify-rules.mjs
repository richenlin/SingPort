// Run in a disposable preview or a fresh isolated Tauri development profile.
// The native harness must supply the exact SINGPORT_HOME. Never touch a user's rules.
export async function verifyRules(expectedRoot) {
  const ipc = window.__TAURI_INTERNALS__;
  if (ipc && (!expectedRoot || (await ipc.invoke("paths")).root !== expectedRoot ||
    (await ipc.invoke("rules_list")).length)) throw Error("Expected empty isolated profile");
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  const check = (test, message) => { if (!test) throw Error(message); };
  const find = selector => document.querySelector(selector);
  const wait = async (read, message) => {
    for (let i = 0; i < 150; i++) {
      const result = read();
      if (result) return result;
      await sleep(40);
    }
    throw Error(message);
  };
  const click = async element => {
    check(element && !element.disabled, "Missing or disabled button");
    element.click();
    await sleep(35);
  };
  const form = "#custom-rule-form";
  const field = selector => find(form + " " + selector);
  const segment = (group, item) => field("fieldset:nth-child(" + group + ") .segmented button:nth-child(" + item + ")");
  const choose = (group, item) => click(segment(group, item));
  const fill = async (selector, value) => {
    const input = field(selector);
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), "value").set.call(input, value);
    input.dispatchEvent(new Event(input.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
    await sleep(35);
  };
  const save = () => find('button[form="custom-rule-form"]');
  const add = () => click(find(".rules-head button"));
  const rows = () => [...document.querySelectorAll(".rules-row")];
  const row = value => rows().find(r => r.querySelector(".rules-value").textContent === value);
  const edit = r => click(r.querySelector(".rules-edit"));
  const submit = async () => {
    await click(save());
    await wait(() => !find(form), "Save failed");
  };
  await wait(() => find(".prefs-toolbar"), "Settings not mounted");
  await click(find(".prefs-toolbar .segmented button:nth-child(2)"));
  await wait(() => find(".rules-head button"), "Rules not mounted");
  const before = rows().length;
  await add();
  check(segment(2, 2).disabled && save().disabled, "Unsafe default");
  await fill("textarea", "first.test\nhttps://bad");
  check(save().disabled && field('[role="alert"]'), "Bad input accepted");
  await fill("textarea", "FIRST.test.\nfirst.test\nsecond.test");
  check(save().textContent.includes("2"), "Batch count");
  await submit();
  check(rows().length === before + 2, "Batch deduplication");
  await edit(row("first.test"));
  await choose(3, 2);
  await submit();
  await add();
  await fill("textarea", "first.test");
  check(field(".rule-warning"), "Conflict warning missing");
  await choose(1, 2);
  await choose(2, 2);
  check(save().disabled, "Empty app scope accepted");
  await fill(".rule-app-picker input.control", "/bad/name");
  check(save().disabled, "Process name accepted a path");
  await fill(".rule-app-picker input.control", "ExampleApp");
  await choose(3, 2);
  await submit();
  const wildcard = rows().at(-1);
  await edit(wildcard);
  check(segment(2, 2).ariaPressed === "true" && field("input[type=checkbox]").checked, "Wildcard hydration");
  await choose(1, 1);
  check(segment(2, 2).disabled && save().disabled, "Wildcard widened");
  await click(find(".modal-foot button"));
  await add();
  await choose(1, 2);
  await fill(".rule-app-picker input.control", "ExampleApp");
  await click(field(".rule-app-picker button:last-of-type"));
  await fill(".rule-app-picker input.control", "OtherApp");
  await fill("textarea", ".scope.test\nsub.test");
  await fill("select", "domain-suffix");
  await submit();
  check(rows().indexOf(row("scope.test")) < rows().indexOf(wildcard), "Wildcard priority");
  await edit(row("scope.test"));
  check(field("select").value === "domain-suffix" && field(".rule-app-candidates").children.length === 2, "App hydration");
  await choose(3, 3);
  await fill("textarea", "edited.test\nextra.test");
  await submit();
  check(!row("scope.test") && row("edited.test") && row("extra.test"), "Batch edit");
  for (const [kind, value] of [["ip-cidr", "127.0.0.0/8"], ["geo-ip", "cn"], ["geo-site", "google"]]) {
    await add();
    await choose(2, 3);
    await fill("select", kind);
    await fill("input.control", value);
    if (kind === "ip-cidr") check(field(".rule-warning"), "Missing infrastructure warning");
    await submit();
    await edit(row(value));
    check(field("select").value === kind && field("input.control").value === value, "Advanced hydration " + kind);
    await click(find(".modal-foot button"));
  }
  check(rows().length === before + 9, "Unexpected rule count");
  if (ipc) {
    const saved = await ipc.invoke("rules_list");
    check(saved.length === 9 && saved[0].action === "direct" && saved[1].action === "proxy", "All-app actions");
    check(saved[2].action === "block" && saved[3].applications.length === 2 && saved[4].action === "proxy", "Scoped actions");
    check(saved[5].value === "*" && saved[5].action === "direct", "Wildcard precedence");
  }
  return "PASS " + (ipc ? "Tauri" : "preview") + " · 9 rules";
}
