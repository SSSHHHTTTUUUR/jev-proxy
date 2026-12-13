// Regression checks for research/capture_dsh_image_context.mjs.
// Uses only Node built-ins and the harness's offline fixtures.

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'

const here = fileURLToPath(new URL('.', import.meta.url))
const harness = fileURLToPath(new URL('./capture_dsh_image_context.mjs', import.meta.url))

function runHarness() {
  return execFileSync(process.execPath, [harness], {
    cwd: here,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  })
}

function installedDshAvailable() {
  try {
    execFileSync('which', ['dsh'], { stdio: 'ignore' })
    return true
  } catch {
    return false
  }
}

test('installed DSH image-context assessment is deterministic and fail-closed',
  { skip: installedDshAvailable() ? false : 'installed DSH is not available' }, () => {
  const first = runHarness()
  const second = runHarness()
  assert.equal(second, first, 'harness output must be byte-identical across runs')

  const report = JSON.parse(first)
  assert.equal(report.schema, 'dsh-image-context-results/1')
  assert.equal(report.installed.dsh, '0.2.2-rc.5')
  assert.equal(report.installed.pi_ai, '1.8.0')
  assert.equal(report.fixture.provider_calls, 0)
  assert.equal(report.tokens_and_billing.provider_calls, 0)
  assert.equal(report.tokens_and_billing.token_counts_measured, false)

  assert.equal(report.static_checks.pi_ai_on_payload_hook.present, true)
  assert.equal(report.static_checks.dsh_adapter_forwards_on_payload.present, false)
  assert.equal(report.static_checks.dsh_image_reuse_event_present, false)
  assert.equal(report.static_checks.image_block.detail_field_present, false)
  assert.equal(report.static_checks.openai_serializer.image_detail_field_present, false)

  const repeatedTwo = report.scenarios.repeated_2
  assert.equal(repeatedTwo.baseline.image_occurrences, 2)
  assert.equal(repeatedTwo.wire_reuse_probe.image_occurrences, 1)
  assert.equal(repeatedTwo.wire_reuse_probe.replacement_reference_count, 1)
  assert.equal(repeatedTwo.wire_reuse_probe.dangling_reference_count, 0)
  assert.equal(repeatedTwo.restoration.restored_equals_baseline, true)
  assert.equal(repeatedTwo.restoration.restored_equals_reuse_probe, false)
  assert.ok(repeatedTwo.wire_reuse_probe.body_bytes < repeatedTwo.baseline.body_bytes)

  const repeatedFour = report.scenarios.repeated_4
  assert.equal(repeatedFour.baseline.image_occurrences, 4)
  assert.equal(repeatedFour.wire_reuse_probe.image_occurrences, 1)
  assert.equal(repeatedFour.wire_reuse_probe.replacement_reference_count, 3)

  const prefix = report.scenarios.multi_turn_prefix
  assert.equal(prefix.checks.incremental_reuse_preserves_first_request_prefix, true)
  assert.equal(prefix.checks.retroactive_reuse_preserves_first_request_prefix, false)

  const plugin = report.scenarios.plugin_projection_composition
  assert.equal(plugin.plugin_event_type, 'plugin:test/reuse')
  assert.equal(plugin.plugin_event_ignorable, true)
  assert.equal(plugin.baseline.image_occurrences, 2)
  assert.equal(plugin.projected.image_occurrences, 1)
  assert.equal(plugin.projected.replacement_reference_count, 1)
  assert.equal(plugin.restoration.with_owning_projection_equals_projected, true)
  assert.equal(plugin.restoration.without_projection_equals_baseline, true)
  assert.equal(plugin.checks.plugin_projection_can_change_model_visible_bytes, true)
  assert.equal(plugin.checks.restoration_depends_on_composition, true)
  assert.equal(plugin.checks.plugin_reference_survives_compaction_with_dangling_anchor, true)
  assert.equal(plugin.checks.supported, false)
  assert.equal(plugin.checks.contract_compliant, false)
  assert.equal(plugin.compaction.image_occurrences, 0)
  assert.equal(plugin.compaction.replacement_reference_count, 1)
  assert.equal(plugin.compaction.dangling_reference_count, 1)
  assert.equal(plugin.compaction.anchor_on_surface, false)

  assert.equal(report.scenarios.distinct_comparison.fail_closed, true)
  assert.equal(report.scenarios.same_image_explicit_comparison.reuse_would_drop_comparison_image, true)
  assert.equal(report.scenarios.same_image_explicit_comparison.checks.comparison_intent_preserved, false)

  const representation = report.scenarios.representation_identity
  assert.equal(representation.request_image_read_calls, 1)
  assert.equal(representation.same_attachment_same_target_variant_equal, true)
  assert.equal(representation.same_bytes_different_target_variant_equal, false)
  assert.equal(representation.serialized_detail_field_present, false)
  assert.deepEqual(representation.serialized_image_url_keys, ['url'])
  assert.equal(representation.variant_id_present_in_serialized_body, false)

  for (const name of ['count_eviction', 'byte_eviction']) {
    const scenario = report.scenarios[name]
    assert.equal(scenario.error_code, 'IMAGE_OFFLOAD_REQUIRED')
    assert.equal(scenario.offload_images, 1)
    assert.equal(scenario.anchor_present, false)
    assert.equal(scenario.duplicate_present, true)
    assert.equal(scenario.constrained.dangling_reference_count, 0)
    assert.equal(scenario.fail_closed_after_eviction, true)
    assert.equal(scenario.checks.durable_anchor_for_reuse, false)
  }

  const compaction = report.scenarios.compaction_anchor_removed
  assert.equal(compaction.anchor_on_surface_after_compaction, false)
  assert.equal(compaction.anchor_tool_result_event_still_logged, true)
  assert.equal(compaction.anchor_attachment_reference_still_logged, true)
  assert.equal(compaction.duplicate_image_present_after_compaction, true)
  assert.equal(compaction.fail_closed_after_compaction, true)
  assert.equal(compaction.restoration.body_identical, true)
  assert.equal(compaction.wire_reuse_reference_would_dangle_after_compaction, true)

  const multiAgent = report.scenarios.parent_subagent
  assert.equal(multiAgent.child_header.parent_session_present, true)
  assert.equal(multiAgent.checks.scope_isolation, true)
  assert.equal(multiAgent.checks.cross_session_anchor_resolution_available, false)
  assert.equal(multiAgent.child_restoration.body_identical, true)

  assert.equal(report.decision.integration, 'disabled')
  assert.equal(report.decision.invariants.supported_reuse_surface_available, false)
  assert.equal(report.decision.invariants.no_reference_to_absent_image, false)
  assert.equal(report.decision.invariants.supported_path_no_reference_to_absent_image, true)
  assert.equal(report.decision.invariants.plugin_projection_no_reference_to_absent_image, false)
  assert.equal(report.decision.invariants.model_visible_reconstructable_through_wire_reuse, false)
  assert.equal(report.decision.invariants.model_visible_reconstructable_across_compositions, false)
  assert.equal(report.decision.invariants.plugin_projection_supported, false)
  assert.equal(report.decision.invariants.plugin_projection_solves_anchor_liveness, false)
  assert.equal(report.decision.invariants.comparison_intent_preserved, false)
})
