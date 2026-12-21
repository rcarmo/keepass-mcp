import { describe, expect, test } from "bun:test";
import { renderToString } from "preact-render-to-string";
import type { EntrySummary } from "../api";
import { highlightMatches, rankTypeaheadMatches, TypeaheadSearch } from "./TypeaheadSearch";

const sampleCatalog: EntrySummary[] = [
  {
    uuid: "1111",
    path: "logins/github.com/personal",
    group_path: "logins/github.com",
    title: "personal",
    kind: "login",
    username: "rcarmo@example.com",
    url: "https://github.com/login",
    tags: ["personal", "otp"],
    has_password: true,
    has_otp: true,
    has_notes: true,
    expires: false,
    expired: false,
  },
  {
    uuid: "2222",
    path: "tokens/cloudflare.com/prod/caddy-dns-acme",
    group_path: "tokens/cloudflare.com/prod",
    title: "caddy-dns-acme",
    kind: "service_token",
    username: "cf_tok_prefix",
    url: "https://api.cloudflare.com",
    tags: ["prod", "service-token"],
    has_password: true,
    has_otp: false,
    has_notes: true,
    expires: true,
    expired: false,
  },
];

describe("TypeaheadSearch", () => {
  test("ranks prefix and multi-token matches accurately", () => {
    const res1 = rankTypeaheadMatches(sampleCatalog, "caddy cloudflare");
    expect(res1.length).toBe(1);
    expect(res1[0]!.uuid).toBe("2222");

    const res2 = rankTypeaheadMatches(sampleCatalog, "github");
    expect(res2.length).toBe(1);
    expect(res2[0]!.uuid).toBe("1111");
  });

  test("highlights matched substrings with <mark>", () => {
    const html = renderToString(<div>{highlightMatches("caddy-dns-acme", "dns")}</div>);
    expect(html).toContain('<mark class="f-highlight">dns</mark>');
  });

  test("renders combobox input with shortcut badge", () => {
    const html = renderToString(
      <TypeaheadSearch
        query=""
        onQueryChange={() => {}}
        catalog={sampleCatalog}
        selectedUuid=""
        onSelectEntry={() => {}}
      />
    );
    expect(html).toContain('aria-autocomplete="list"');
    expect(html).toContain("typeahead-kbd");
  });
});
