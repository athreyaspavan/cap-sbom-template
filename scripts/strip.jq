# Remove what an outsider should not learn from a stored SBOM: links, people, repo URLs, the app's real name.
# Package names and versions stay: they are what the store is for.
# shortcut: your own Maven modules keep their groupId (e.g. com.customer.app) as components; use neutral groupIds if that matters.
def clean_purl:
  split("?") as $p
  | if ($p | length) > 1 then
      $p[0] + ($p[1] | split("&") | map(select(test("^(vcs_url|repository_url|download_url)=") | not))
               | if length > 0 then "?" + join("&") else "" end)
    else $p[0] end;

del(.. | .externalReferences?, .author?, .authors?, .supplier?, .manufacturer?, .description?)
| walk(if type == "object" and has("purl") then .purl |= clean_purl else . end)
| (.metadata.component["bom-ref"] // "") as $old
| .metadata.component |= ((. // {}) + {name: $id, version: $ver} | del(.group, .purl))
| if $old != "" then
    .metadata.component["bom-ref"] = $id
    | .dependencies |= ((. // []) | map(
        (if .ref == $old then .ref = $id else . end)
        | (if .dependsOn then .dependsOn |= map(if . == $old then $id else . end) else . end)))
  else . end
