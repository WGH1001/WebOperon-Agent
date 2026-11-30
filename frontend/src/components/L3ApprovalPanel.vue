<script setup lang="ts">
import { computed, ref } from 'vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';

const auth = useAuthStore();
const cockpit = useCockpitStore();

const comment = ref('');
const roiZoomed = ref(false);

const detail = computed(() => cockpit.activeApprovalDetail);

const isSameInitiator = computed(() => {
  if (!detail.value || !auth.user) return false;
  return detail.value.initiator_id === auth.user.user_id;
});

const strictAdminApproval = computed(() => Boolean(cockpit.tenantPolicy?.strict_admin_approval));

// 自批被禁止：租户严格审批模式，或该审批单启用双人复核
const selfApprovalBlocked = computed(() => {
  if (!isSameInitiator.value || !detail.value) return false;
  return strictAdminApproval.value || Boolean(detail.value.dual_review_required);
});

// 双人复核二审同人拦截：一审签章人不得在二审阶段再次放行/驳回
const isSecondStageSameApprover = computed(() => {
  if (!detail.value || !auth.user) return false;
  return (
    detail.value.status === 'AWAITING_SECOND_APPROVER' &&
    detail.value.first_approver_id === auth.user.user_id
  );
});

const roiDataUrl = computed(() => {
  const b64 = detail.value?.roi_image_base64 ?? '';
  if (!b64) return '';
  let mime = 'image/png';
  if (b64.startsWith('UklGR')) mime = 'image/webp';
  else if (b64.startsWith('/9j/')) mime = 'image/jpeg';
  return `data:${mime};base64,${b64}`;
});

const comparisons = computed(() => detail.value?.reconciliation?.comparisons ?? []);

const canClickApprove = computed(() => {
  if (!auth.canDecideApproval || !detail.value) return false;
  if (cockpit.approvalLockedStale || cockpit.approvalSubmitting) return false;
  if (selfApprovalBlocked.value || isSecondStageSameApprover.value) return false;
  if (detail.value.status !== 'PENDING' && detail.value.status !== 'AWAITING_SECOND_APPROVER') return false;
  return true;
});

const canClickReject = computed(() => {
  if (!auth.canDecideApproval || !detail.value) return false;
  if (cockpit.approvalLockedStale || cockpit.approvalSubmitting) return false;
  if (selfApprovalBlocked.value || isSecondStageSameApprover.value) return false;
  if (detail.value.status !== 'PENDING' && detail.value.status !== 'AWAITING_SECOND_APPROVER') return false;
  return true;
});

async function handleDecision(decision: 'APPROVE' | 'REJECT'): Promise<void> {
  if (!detail.value) return;
  await cockpit.submitApprovalDecision(detail.value.approval_id, decision, comment.value.trim());
}
</script>

<template>
  <aside class="panel-card approval-pane" data-testid="screen-l3-approval">
    <div class="section-head">
      <h2 class="section-title">画面三 · L3 不可逆审批与放行</h2>
      <span class="badge badge-danger">待批 {{ cockpit.pendingApprovals.length }}</span>
    </div>

    <div v-if="cockpit.approvalNotice" class="notice-box" data-testid="approval-notice-banner">
      {{ cockpit.approvalNotice }}
    </div>
    <div v-if="cockpit.approvalError" class="error-box" data-testid="approval-error-banner">
      {{ cockpit.approvalError }}
    </div>

    <!-- 待审批队列 -->
    <div class="pending-list">
      <div v-if="cockpit.pendingApprovals.length === 0" class="empty-tip">
        当前租户暂无待人工放行的 L3 动作
      </div>
      <button
        v-for="item in cockpit.pendingApprovals"
        :key="item.approval_id"
        type="button"
        class="approval-item"
        :class="{ 'approval-item-active': cockpit.activeApprovalId === item.approval_id }"
        :data-testid="`approval-queue-item-${item.approval_id}`"
        @click="cockpit.selectApproval(item.approval_id)"
      >
        <div class="approval-item-top">
          <span class="mono">{{ item.approval_id }}</span>
          <span class="badge badge-warn">{{ item.approval_stage }}</span>
        </div>
        <div class="approval-target">{{ item.target_label || 'L3 不可逆提交动作' }}</div>
      </button>
    </div>

    <!-- 审批证据核验与签章 -->
    <section v-if="detail" class="approval-detail" data-testid="approval-detail-panel">
      <div class="sub-panel meta-box">
        <div><strong>动作目标：</strong>{{ detail.target_label }}</div>
        <div class="mono small-url">{{ detail.page_url }}</div>
        <div class="stage-row">
          <span class="badge badge-violet">
            {{ detail.dual_review_required ? '双人复核会签模式' : '单人终审模式' }}
          </span>
          <span class="badge badge-sky">{{ detail.approval_stage }}</span>
          <span v-if="detail.reissued_from" class="badge badge-warn">
            重拍照继承自 {{ detail.reissued_from }}
          </span>
        </div>
        <div v-if="detail.first_approver_id" class="mono first-approver">
          一审签章人：{{ detail.first_approver_id }}
        </div>
      </div>

      <!-- 局部 ROI 核验截图 -->
      <div class="sub-panel roi-box">
        <div class="roi-head">
          <span class="field-label">局部 ROI 核验截图</span>
          <button
            v-if="roiDataUrl"
            type="button"
            class="btn"
            @click="roiZoomed = !roiZoomed"
          >
            {{ roiZoomed ? '还原视图' : '放大审视' }}
          </button>
        </div>
        <img
          v-if="roiDataUrl"
          :src="roiDataUrl"
          alt="L3 动作局部 ROI 核验截图"
          class="roi-img"
          :class="{ 'roi-zoomed': roiZoomed }"
          data-testid="l3-roi-image"
        />
        <div v-else class="empty-tip">暂无 ROI 核验截图</div>
      </div>

      <!-- Decimal 逐字段反读对账表（零前端浮点运算） -->
      <div class="sub-panel">
        <div class="reconcile-head">
          <span class="field-label">Decimal 逐字段回读对账表</span>
          <span
            class="badge mono"
            :class="detail.reconciliation?.all_matched ? 'badge-ok' : 'badge-danger'"
            data-testid="reconciliation-match-badge"
          >
            {{ detail.reconciliation?.all_matched ? '全字段一致' : '存在不一致' }}
            (总差额 ¥{{ detail.reconciliation?.total_diff_yuan ?? '0.00' }})
          </span>
        </div>

        <table class="reconcile-table mono" data-testid="reconciliation-table">
          <thead>
            <tr>
              <th>字段</th>
              <th>预期值</th>
              <th>网页回读</th>
              <th>差额</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="row in comparisons"
              :key="row.field_key"
              :class="{ 'row-mismatch': !row.matched }"
            >
              <td>{{ row.label }}</td>
              <td>{{ row.expected_value }}</td>
              <td>{{ row.actual_value }}</td>
              <td>{{ row.diff_yuan ?? '-' }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="!auth.canDecideApproval" class="sub-panel role-hint" data-testid="approval-role-guard">
        当前角色仅可查看，无权执行放行/驳回签章（当前角色：{{ auth.role }}）。
      </div>

      <div
        v-else-if="isSecondStageSameApprover"
        class="error-box"
        data-testid="second-approver-guard"
      >
        你已完成一审签章，双人复核二审须由另一名用户完成。
      </div>

      <div
        v-else-if="isSameInitiator && strictAdminApproval"
        class="error-box"
        data-testid="same-initiator-guard"
      >
        当前租户要求他人审批：已开启严格审批模式，发起人不可放行本人发起的 L3 动作（initiator_id={{ detail.initiator_id }}）。
      </div>

      <div
        v-else-if="isSameInitiator && detail.dual_review_required"
        class="error-box"
        data-testid="same-initiator-guard"
      >
        当前任务启用双人复核，禁止发起人自批，必须由另一名用户完成审批（initiator_id={{ detail.initiator_id }}）。
      </div>

      <div
        v-else-if="isSameInitiator"
        class="warn-box"
        data-testid="self-approval-warning"
      >
        你正在放行自己发起的不可逆操作，本次操作会写入审计链（SELF_APPROVAL）。请再次核对 ROI 截图与 Decimal 对账表。
      </div>

      <div v-if="auth.canDecideApproval" class="decision-actions">
        <textarea
          v-model="comment"
          rows="2"
          class="textarea-control"
          placeholder="填写核验意见或驳回原因"
          data-testid="approval-comment-input"
        />
        <div class="decision-btns">
          <button
            type="button"
            class="btn btn-success"
            :disabled="!canClickApprove"
            data-testid="approve-btn"
            @click="handleDecision('APPROVE')"
          >
            确认放行 (APPROVE)
          </button>
          <button
            type="button"
            class="btn btn-danger"
            :disabled="!canClickReject"
            data-testid="reject-btn"
            @click="handleDecision('REJECT')"
          >
            驳回修改 (REJECT)
          </button>
        </div>
      </div>
    </section>
  </aside>
</template>

<style scoped>
.approval-pane {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.section-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.section-title {
  margin: 0;
  font-size: 14px;
}

.notice-box {
  padding: 8px 10px;
  border-radius: 7px;
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  color: var(--accent-text);
  font-size: 12px;
}

.error-box {
  padding: 8px 10px;
  border-radius: 7px;
  background: var(--danger-soft);
  border: 1px solid var(--danger-border);
  color: var(--danger-text);
  font-size: 12px;
}

.warn-box {
  padding: 8px 10px;
  border-radius: 7px;
  background: var(--warn-soft);
  border: 1px solid var(--warn-amber);
  color: var(--warn-text);
  font-size: 12px;
  font-weight: 600;
}

.pending-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.approval-item {
  text-align: left;
  border: 1px solid var(--border-subtle);
  background: var(--bg-panel);
  color: var(--text-primary);
  border-radius: 7px;
  padding: 8px 10px;
  cursor: pointer;
}

.approval-item-active {
  border-color: var(--danger-rose);
  background: var(--danger-soft);
}

.approval-item-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
  font-size: 11px;
}

.approval-target {
  margin-top: 4px;
  font-size: 12px;
  font-weight: 600;
}

.approval-detail {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.meta-box {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.small-url {
  font-size: 11px;
  color: var(--text-muted);
  word-break: break-all;
}

.stage-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.first-approver {
  font-size: 11px;
  color: var(--ok-emerald);
}

.roi-head,
.reconcile-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
  margin-bottom: 6px;
}

.roi-img {
  width: 100%;
  border-radius: 6px;
  border: 1px solid var(--border-subtle);
  display: block;
}

.roi-zoomed {
  transform: scale(1.18);
  transform-origin: center;
}

.reconcile-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 11px;
}

.reconcile-table th,
.reconcile-table td {
  border-bottom: 1px solid var(--border-subtle);
  padding: 5px 4px;
  text-align: left;
}

.row-mismatch {
  background: var(--danger-soft);
  color: var(--danger-text);
}

.decision-actions {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.decision-btns {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.empty-tip,
.role-hint {
  color: var(--text-muted);
  font-size: 12px;
}
</style>
