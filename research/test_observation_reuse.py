import base64
from copy import deepcopy
import unittest

from observation_reuse import transform_request


def observation(call, pixels=b"synthetic-image", detail=None, mime="image/png"):
    url = {"url": "data:" + mime + ";base64," + base64.b64encode(pixels).decode()}
    if detail is not None:
        url["detail"] = detail
    return [
        {"role": "assistant", "tool_calls": [
            {"id": call, "type": "function", "function": {
                "name": "read_image", "arguments": '{"file_path":"' + call + '.png"}'}}
        ]},
        {"role": "tool", "tool_call_id": call, "content": call + ".png"},
        {"role": "user", "content": [
            {"type": "text", "text": "Attached image(s) from tool result:"},
            {"type": "image_url", "image_url": url},
        ]},
    ]


class ObservationReuseTests(unittest.TestCase):
    def test_exact_repeat_retains_tool_order_and_anchor(self):
        request = {"messages": observation("before") + observation("after")}
        original = deepcopy(request)
        result = transform_request(request, reusable_tool_calls=["after"])
        self.assertEqual(request, original)
        self.assertEqual(result.request["messages"][:-1], original["messages"][:-1])
        self.assertEqual(len(result.replacements), 1)
        self.assertEqual(result.replacements[0].prior_tool_call_id, "before")
        self.assertEqual(result.request["messages"][-1]["content"][-1]["type"], "text")

    def test_uncertain_or_comparison_use_keeps_pixels_by_default(self):
        request = {"messages": [{"role": "user", "content": "Сопоставь исходные кадры."}]
                   + observation("before") + observation("after")}
        self.assertIs(transform_request(request).request, request)

    def test_evicted_anchor_cannot_be_used_and_restored_one_can(self):
        first, second = observation("before"), observation("after")
        self.assertFalse(transform_request({"messages": second},
                                           reusable_tool_calls=["after"]).replacements)
        self.assertTrue(transform_request({"messages": first + second},
                                          reusable_tool_calls=["after"]).replacements)

    def test_a_persisted_reference_is_not_a_raw_anchor(self):
        first, second, third = (observation(label) for label in ("one", "two", "three"))
        request = transform_request({"messages": first + second}, reusable_tool_calls=["two"]).request
        restored = {"messages": request["messages"][3:] + third}
        self.assertFalse(transform_request(restored, reusable_tool_calls=["three"]).replacements)

    def test_incompatible_representation_and_changed_bytes_are_kept(self):
        for kwargs in ({"pixels": b"changed"}, {"detail": "low"}, {"mime": "image/jpeg"}):
            with self.subTest(kwargs=kwargs):
                request = {"messages": observation("before") + observation("after", **kwargs)}
                self.assertFalse(transform_request(request, reusable_tool_calls=["after"]).replacements)

    def test_foreign_request_shape_is_kept(self):
        request = {"messages": observation("a") + observation("b"), "input": []}
        self.assertIs(transform_request(request, reusable_tool_calls=["b"]).request, request)

    def test_multi_call_batch_and_duplicate_ids_fail_closed(self):
        first, second = observation("before"), observation("after")
        second[0]["tool_calls"] += first[0]["tool_calls"]
        request = {"messages": first + second}
        self.assertFalse(transform_request(request, reusable_tool_calls=["after"]).replacements)
        request = {"messages": first + first}
        self.assertFalse(transform_request(request, reusable_tool_calls=["before"]).replacements)

    def test_malformed_inline_image_is_kept(self):
        first, second = observation("before"), observation("after")
        second[-1]["content"][-1]["image_url"]["url"] = "data:image/png;base64,%%%"
        request = {"messages": first + second}
        self.assertFalse(transform_request(request, reusable_tool_calls=["after"]).replacements)


if __name__ == "__main__":
    unittest.main()
