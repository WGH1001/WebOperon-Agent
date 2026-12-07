<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useAuthStore } from '../stores/auth';
import { useCockpitStore } from '../stores/cockpit';
import { formatApprovalStage, formatLocalDateTime } from '../utils/formatters';

const auth = useAuthStore();
const cockpit = useCockpitStore();

const comment = ref('');
const lightboxOpen = ref(false);

watch(
  () => cockpit.activeApprovalId,
  () => {
    comment.value = '';
  },
);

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

// 双人复核二审同人拦截：一审签章人不得在二审阶段再次确认/拒绝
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
  const note = comment.value.trim();
  await cockpit.submitApprovalDecision(detail.value.approval_id, decision, note);
  comment.value = '';
}
</script>

<template>
  <aside class="panel-card approval-pane" data-testid="screen-l3-approval">
    <div class="section-head">
      <h2 class="section-title">提交前人工确认</h2>
      <span class="badge badge-danger">待确认 {{ cockpit.pendingApprovals.length }}</span>
    </div>

    <div v-if="cockpit.approvalNotice" class="notice-box" data-testid="approval-notice-banner">
      {{ cockpit.approvalNotice }}
    </div>
    <div v-if="cockpit.approvalError" class="error-box" data-testid="approval-error-banner">
      {{ cockpit.approvalError }}
    </div>

    <!-- 待确认队列 -->
    <div class="pending-list">
      <div v-if="cockpit.pendingApprovals.length === 0" class="empty-tip">
        当前暂无等待提交前人工确认的操作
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
          <span class="badge badge-warn" :title="item.approval_stage">
            {{ formatApprovalStage(item.approval_stage) }}
          </span>
        </div>
        <div class="approval-target">{{ item.target_label || '提交前人工确认操作' }}</div>
      </button>
    </div>

    <!-- 核验证据与确认按钮 -->
    <section v-if="detail" class="approval-detail" data-testid="approval-detail-panel">
      <div class="sub-panel meta-box">
        <div><strong>操作目标：</strong>{{ detail.target_label }}</div>
        <div class="mono small-url">{{ detail.page_url }}</div>
        <div class="meta-time" :title="detail.expires_at_iso">
          有效期至：{{ formatLocalDateTime(detail.expires_at_iso) }}
        </div>
        <div class="stage-row">
          <span class="badge badge-violet">
            {{ detail.dual_review_required ? '双人复核模式' : '单人确认模式' }}
          </span>
          <span class="badge badge-sky" :title="detail.approval_stage">
            {{ formatApprovalStage(detail.approval_stage) }}
          </span>
          <span v-if="detail.reissued_from" class="badge badge-warn">
            重拍照继承自 {{ detail.reissued_from }}
          </span>
        </div>
        <div v-if="detail.first_approver_id" class="mono first-approver">
          一审确认人：{{ detail.first_approver_id }}
        </div>
      </div>

      <!-- 局部核验截图 -->
      <div class="sub-panel roi-box">
        <div class="roi-head">
          <span class="field-label" title="ROI 局部核验截图">操作位置局部核验截图</span>
          <button
            v-if="roiDataUrl"
            type="button"
            class="btn btn-sm"
            data-testid="roi-zoom-btn"
            @click="lightboxOpen = true"
          >
            放大核验
          </button>
        </div>
        <img
          v-if="roiDataUrl"
          :src="roiDataUrl"
          alt="操作位置局部核验截图"
          class="roi-img"
          data-testid="l3-roi-image"
          @click="lightboxOpen = true"
        />
        <div v-else class="empty-tip">暂无局部核验截图</div>
      </div>

      <!-- 高精度金额逐字段反读对账表 -->
      <div class="sub-panel">
        <div class="reconcile-head">
          <span class="field-label" title="Decimal 逐字段网页回读对账（零前端浮点运算）">
            金额与字段回读对账表
          </span>
          <span
            class="badge mono"
            :class="detail.reconciliation?.all_matched ? 'badge-ok' : 'badge-danger'"
            data-testid="reconciliation-match-badge"
          >
            {{ detail.reconciliation?.all_matched ? '全字段一致' : '存在不一致' }}
            (总差额 ¥{{ detail.reconciliation?.total_diff_yuan ?? '0.00' }})
          </span>
        </div>

        <table v-if="comparisons.length > 0" class="reconcile-table mono" data-testid="reconciliation-table">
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
        <div v-else class="empty-tip" data-testid="reconciliation-empty-hint">
          本次高风险操作不涉及特定金额或字段回读比对，请重点核验上方操作位置局部截图
        </div>
      </div>

      <div v-if="!auth.canDecideApproval" class="sub-panel role-hint" data-testid="approval-role-guard">
        当前身份仅可查看，无权执行同意或拒绝操作。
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
        :title="`发起人：${detail.initiator_id}`"
      >
        当前租户已开启严格审批模式，发起人不可确认本人发起的高风险操作。
      </div>

      <div
        v-else-if="isSameInitiator && detail.dual_review_required"
        class="error-box"
        data-testid="same-initiator-guard"
        :title="`发起人：${detail.initiator_id}`"
      >
        当前任务启用双人复核，禁止发起人自批，须由另一名用户完成确认。
      </div>

      <div
        v-else-if="isSameInitiator"
        class="warn-box"
        data-testid="self-approval-warning"
        title="事件类型：SELF_APPROVAL"
      >
        当前为本人自批确认自己发起的高风险操作，同意后将记入防篡改操作记录；请再次核对局部截图与金额对账表。
      </div>

      <div v-if="auth.canDecideApproval" class="decision-actions">
        <textarea
          v-model="comment"
          rows="2"
          class="textarea-control"
          placeholder="填写核验意见或拒绝原因"
          data-testid="approval-comment-input"
        />
        <div class="decision-btns">
          <button
            type="button"
            class="btn btn-success"
            :disabled="!canClickApprove"
            title="APPROVE"
            data-testid="approve-btn"
            @click="handleDecision('APPROVE')"
          >
            同意执行
          </button>
          <button
            type="button"
            class="btn btn-danger"
            :disabled="!canClickReject"
            title="REJECT"
            data-testid="reject-btn"
            @click="handleDecision('REJECT')"
          >
            拒绝执行
          </button>
        </div>
      </div>
    </section>

    <div
      v-if="lightboxOpen && roiDataUrl"
      class="lightbox-backdrop"
      data-testid="roi-lightbox-modal"
      @click.self="lightboxOpen = false"
    >
      <div class="lightbox-card">
        <div class="lightbox-head">
          <strong>操作位置局部核验大图</strong>
          <button type="button" class="btn btn-sm" @click="lightboxOpen = false">关闭</button>
        </div>
        <img :src="roiDataUrl" alt="操作位置局部核验大图" class="lightbox-img" />
      </div>
    </div>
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

.small-url,
.meta-time {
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
  cursor: zoom-in;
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

.lightbox-backdrop {
  position: fixed;
  inset: 0;
  z-index: 1200;
  background: rgba(15, 23, 42, 0.72);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
}

.lightbox-card {
  max-width: 90vw;
  max-height: 90vh;
  background: var(--bg-card);
  border-radius: 10px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
}

.lightbox-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}

.lightbox-img {
  max-width: 84vw;
  max-height: 76vh;
  object-fit: contain;
  border-radius: 6px;
  border: 1px solid var(--border-subtle);
}
</style>
