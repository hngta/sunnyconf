"""Model parameter contract at the SunnyConf HTTP handler boundary."""
import json
import unittest
from unittest.mock import Mock, patch

from .. import server


class TestModelParams(unittest.TestCase):
  def setUp(self):
    self.handler = object.__new__(server._Handler)
    self.params = Mock()
    self.params.get_bool.return_value = False
    self.handler.server = Mock(params=self.params)
    self.handler._send = lambda status, body: (status, body)
    self.handler._body_json = Mock()
    self.start_patch(server.schema_gen, "index_by_key", return_value={})
    self.exists = self.start_patch(server.registry, "exists", return_value=True)
    self.start_patch(server.registry, "get", return_value=Mock(type="JSON"))

  def start_patch(self, obj, name, **kwargs):
    patcher = patch.object(obj, name, **kwargs)
    self.addCleanup(patcher.stop)
    return patcher.start()

  def put(self, key, value):
    self.handler._body_json.return_value = {"value": value}
    return self.handler._put_param(key)[0]

  def test_read_only_catalogs(self):
    for key in ("ModelManager_ActiveJson", "ModelManager_ModelsCache", "ModelManager_ModelsCache_Chestnut"):
      self.params.get.return_value = {"qcom": "https://example.com"} if key.endswith("Json") else {"bundles": []}
      status, data = self.handler._get_param(key)
      self.assertEqual(status, 200)
      self.assertEqual(json.loads(data["value"]), self.params.get.return_value)
      self.assertEqual(data["meta"], {"readonly": True, "type": "json"})
      self.assertEqual(self.put(key, "{}"), 403)
      self.assertEqual(self.handler._delete_param(key)[0], 403)

  def test_commands(self):
    key = "ModelManager_DownloadRef"
    self.assertEqual(self.put(key, "abc"), 200)
    self.params.put.assert_called_with(key, "abc")
    self.assertEqual(self.put(key, ""), 200)
    self.params.remove.assert_called_once_with(key)
    self.assertEqual(self.put(key, None), 400)
    for sync in ("ModelManager_LastSyncTime", "ModelManager_LastSyncTime_Chestnut"):
      self.assertEqual(self.put(sync, "0"), 200)
      self.params.put.assert_called_with(sync, 0)
    for bundle in ("ModelManager_ActiveBundle", "ModelManager_ActiveBundleChestnut"):
      self.assertEqual(self.put(bundle, "{}"), 200)
      self.params.put.assert_called_with(bundle, {})
      self.assertEqual(self.put(bundle, "invalid"), 400)

  def test_offroad_only(self):
    self.params.get_bool.return_value = True
    for key in ("ModelManager_DownloadRef", "ModelManager_ActiveBundleChestnut"):
      self.assertEqual(self.put(key, ""), 409)
      self.assertEqual(self.handler._delete_param(key)[0], 409)
    self.params.put.assert_not_called()
    self.params.remove.assert_not_called()

  def test_missing_keys_do_not_advertise_dual_support(self):
    self.exists.return_value = False
    key = "ModelManager_DownloadRef"
    self.assertEqual(self.handler._get_param(key)[0], 404)
    self.assertEqual(self.put(key, "abc"), 404)
    self.assertEqual(self.handler._delete_param(key)[0], 404)
