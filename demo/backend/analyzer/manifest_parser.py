import yaml
from yaml.tokens import AliasToken, AnchorToken, TagToken


class ManifestError(ValueError):
    pass


class StrictLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        depth = getattr(self, "_agentguard_depth", 0)

        if depth > 32:
            raise ManifestError("YAML nesting exceeds limit")

        self._agentguard_depth = depth + 1

        try:
            return super().compose_node(parent, index)
        finally:
            self._agentguard_depth = depth

    def construct_mapping(self, node, deep=False):
        result = {}

        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)

            if not isinstance(key, str):
                raise ManifestError("Metadata keys must be strings")

            if key in result:
                raise ManifestError("Duplicate metadata key")

            result[key] = self.construct_object(
                value_node, deep=deep
            )

        return result


def parse_skill(text):
    if not isinstance(text, str):
        raise ManifestError("Skill must contain text")

    if len(text.encode("utf-8")) > 65536:
        raise ManifestError("Skill exceeds size limit")

    lines = text.lstrip("\ufeff").splitlines()

    if not lines or lines[0].strip() != "---":
        raise ManifestError("Missing YAML frontmatter")

    try:
        end = lines.index("---", 1)
    except ValueError:
        raise ManifestError("Unclosed frontmatter") from None

    header = "\n".join(lines[1:end])

    if len(header.encode("utf-8")) > 8192:
        raise ManifestError("Metadata exceeds size limit")

    try:
        for token in yaml.scan(header):
            if isinstance(token, (AliasToken, AnchorToken, TagToken)):
                raise ManifestError("Unsafe YAML feature")

        metadata = yaml.load(header, Loader=StrictLoader)

    except (yaml.YAMLError, RecursionError) as exc:
        raise ManifestError("Invalid YAML metadata") from exc

    if not isinstance(metadata, dict):
        raise ManifestError("Invalid manifest metadata")

    for field in ("name", "description"):
        value = metadata.get(field)

        if not isinstance(value, str) or not value.strip():
            raise ManifestError("Missing or invalid " + field)

    return {
        "name": metadata["name"],
        "description": metadata["description"],
        "format": "markdown",
        "metadata": metadata,
        "instructions": "\n".join(lines[end + 1:])
    }
