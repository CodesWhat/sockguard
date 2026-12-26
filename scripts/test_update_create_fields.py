import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "update-create-fields.py"
spec = importlib.util.spec_from_file_location("update_create_fields", SCRIPT)
create_fields = importlib.util.module_from_spec(spec)
spec.loader.exec_module(create_fields)

OPENAPI = '''
openapi: "3.2.0"
info:
  title: "Engine API"
  version: "9.9"
components:
  schemas:
    Resources:
      type: "object"
      properties:
        # Applicable to all platforms
        Memory:
          type: "integer"
          description: "nested:"
    # Applicable to UNIX platforms
        CpuShares:
          type: "integer"
    HostConfig:
      allOf:
        - $ref: "#/components/schemas/Resources"
        - type: "object"
          properties:
            Privileged:
              type: "boolean"
            LogConfig:
              type: "object"
              properties:
                Type:
                  type: "string"
    ContainerConfig:
      type: "object"
      properties:
        Hostname:
          type: "string"
        Image:
          type: "string"
paths:
  /containers/create:
    post:
      parameters:
        - name: "name"
          in: "query"
          schema:
            type: "string"
      responses:
        "201":
          content:
            "application/json":
              schema:
                $ref: "#/components/schemas/ContainerCreateResponse"
      requestBody:
        content:
          "application/json":
            schema:
              allOf:
                - $ref: "#/components/schemas/ContainerConfig"
                - type: "object"
                  properties:
                    HostConfig:
                      $ref: "#/components/schemas/HostConfig"
                    NetworkingConfig:
                      $ref: "#/components/schemas/NetworkingConfig"
              example:
                Hostname: ""
  /containers/{id}/json:
    get:
      responses: {}
'''


class DeriveTest(unittest.TestCase):
    def test_collects_top_level_properties_only(self):
        version, root, host = create_fields.derive(OPENAPI)
        self.assertEqual(version, "9.9")
        self.assertEqual(root, ["HostConfig", "Hostname", "Image", "NetworkingConfig"])
        self.assertEqual(host, ["CpuShares", "LogConfig", "Memory", "Privileged"])

    def test_collects_every_all_of_part(self):
        split = OPENAPI.replace(
            """    ContainerConfig:
      type: "object"
      properties:
        Hostname:
          type: "string"
        Image:
          type: "string"
""",
            """    ContainerConfig:
      allOf:
        - type: "object"
          properties:
            Hostname:
              type: "string"
        - type: "object"
          properties:
            Image:
              type: "string"
""",
        )
        self.assertNotEqual(split, OPENAPI)
        _, root, _ = create_fields.derive(split)
        self.assertEqual(root, ["HostConfig", "Hostname", "Image", "NetworkingConfig"])

    def test_fails_when_the_layout_moves(self):
        for old, new in (
            ("#/components/schemas/ContainerConfig", "#/components/schemas/Other"),
            ("    Resources:\n", "    Renamed:\n"),
            ("  schemas:\n", "  other:\n"),
            ("  /containers/create:\n", "  /containers/new:\n"),
            ("      requestBody:\n", "      body:\n"),
            ("                  properties:\n", "                  other:\n"),
        ):
            with self.subTest(old=old):
                self.assertIn(old, OPENAPI)
                with self.assertRaises(ValueError):
                    create_fields.derive(OPENAPI.replace(old, new))


if __name__ == "__main__":
    unittest.main()
