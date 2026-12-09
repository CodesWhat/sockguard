import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "update-create-fields.py"
spec = importlib.util.spec_from_file_location("update_create_fields", SCRIPT)
create_fields = importlib.util.module_from_spec(spec)
spec.loader.exec_module(create_fields)

SWAGGER = '''
info:
  title: "Engine API"
  version: "9.9"
definitions:
  Resources:
    type: "object"
    properties:
      Memory:
        type: "integer"
        description: "nested:"
      CpuShares:
        type: "integer"
  HostConfig:
    allOf:
      - $ref: "#/definitions/Resources"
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
        - name: "body"
          in: "body"
          schema:
            allOf:
              - $ref: "#/definitions/ContainerConfig"
              - type: "object"
                properties:
                  HostConfig:
                    $ref: "#/definitions/HostConfig"
                  NetworkingConfig:
                    $ref: "#/definitions/NetworkingConfig"
            example:
              Hostname: ""
  /containers/{id}/json:
    get:
      responses: {}
'''


class DeriveTest(unittest.TestCase):
    def test_collects_top_level_properties_only(self):
        version, root, host = create_fields.derive(SWAGGER)
        self.assertEqual(version, "9.9")
        self.assertEqual(root, ["HostConfig", "Hostname", "Image", "NetworkingConfig"])
        self.assertEqual(host, ["CpuShares", "LogConfig", "Memory", "Privileged"])

    def test_fails_when_the_create_body_stops_extending_container_config(self):
        moved = SWAGGER.replace("#/definitions/ContainerConfig", "#/definitions/Other")
        with self.assertRaises(ValueError):
            create_fields.derive(moved)

    def test_fails_on_a_missing_definition(self):
        with self.assertRaises(ValueError):
            create_fields.derive(SWAGGER.replace("  Resources:", "  Renamed:"))


if __name__ == "__main__":
    unittest.main()
