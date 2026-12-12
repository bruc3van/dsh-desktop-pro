import { t, tf } from './i18n.js'
import { api, apiBinary } from './api.js'
import { contextTokens } from './format.js'
import { loc } from './localized.js'
import { parseMcpJson } from './mcp-json.js'
import { rolloutPanel } from './rollout.js'
import {
  badge, busy, button, callout, confirmAction, empty, field, h, icon, lineDiff, openDialog, orgDisplayName, searchBox, setFieldError, stableJson, pageHead, panel, select, table,
  tabs, timeCell, toast,
} from './ui.js'
import { orgTreePicker, targetKey } from './org-tree.js'

// ---------- vocabulary ----------

const TOOL_GROUPS = [
  { title: t('命令行与代码执行'), tools: [
    { id: ['bash'], label: t('Bash 命令'), desc: t('在电脑上执行任意 Shell 命令') },
    { id: ['pwsh'], label: 'PowerShell', desc: t('在 Windows 上执行 PowerShell 命令') },
    { id: ['run_code'], label: t('运行代码'), desc: t('允许模型编写并直接运行代码') },
    { id: ['terminal_open', 'terminal_send', 'terminal_read', 'terminal_signal', 'terminal_close', 'terminal_list'], label: t('终端会话'), desc: t('打开并操作交互式终端') },
  ] },
  { title: t('修改文件'), tools: [
    { id: ['write'], label: t('写入文件'), desc: t('新建或覆盖文件') },
    { id: ['edit', 'str_replace_editor'], label: t('编辑文件'), desc: t('修改已有文件内容') },
    { id: ['apply_patch'], label: t('应用补丁'), desc: t('通过补丁批量修改文件') },
  ] },
  { title: t('联网'), tools: [
    { id: ['web_fetch'], label: t('打开网页'), desc: t('读取指定网址的内容') },
    { id: ['web_search'], label: t('网页搜索'), desc: t('通过搜索引擎检索网页信息') },
  ] },
  { title: t('多智能体'), tools: [
    { id: ['subagent', 'subagent_fork'], label: t('子智能体'), desc: t('将子任务委派给其他智能体执行') },
    { id: ['workflow'], label: t('工作流'), desc: t('按预设流程连续执行多步任务') },
  ] },
]
const KNOWN_TOOLS = new Set(TOOL_GROUPS.flatMap(group => group.tools.flatMap(tool => tool.id)))
const TOOL_LABEL = new Map(TOOL_GROUPS.flatMap(group => group.tools.flatMap(tool => tool.id.map(id => [id, tool.label]))))

export function toolLabel(id) {
  return TOOL_LABEL.get(id) ?? id
}

function formatVersionNote(note) {
  if (!note) return null
  if (note === 'created') return t('初始创建')
  const rollback = /^rollback to v(\d+)$/i.exec(note)
  if (rollback) return tf('回滚至 v{n}', { n: rollback[1] })
  return note
}

const TEMPLATES = [
  { id: 'blank', label: t('空白'), desc: t('从零开始配置'), spec: {} },
  { id: 'office', label: t('通用办公'), desc: t('禁用命令行、代码执行和终端，适合非技术岗位'), spec: { tools: { deny: ['bash', 'pwsh', 'run_code', 'terminal_open', 'terminal_send', 'terminal_read', 'terminal_signal', 'terminal_close', 'terminal_list'], message: t('管理员已禁用命令行和代码执行工具。') } } },
  { id: 'readonly', label: t('只读助理'), desc: t('在通用办公基础上再禁用修改文件和联网，仅保留阅读与分析'), spec: { tools: { deny: ['bash', 'pwsh', 'run_code', 'terminal_open', 'terminal_send', 'terminal_read', 'terminal_signal', 'terminal_close', 'terminal_list', 'write', 'edit', 'str_replace_editor', 'apply_patch', 'web_fetch', 'web_search'], message: t('管理员仅允许读取和分析，已禁用文件修改和联网工具。') } } },
]

function contentSummary(spec) {
  const parts = []
  const routes = Object.keys(spec.models?.providers ?? {}).length
  if (routes) parts.push(badge(tf('{n} 个模型路由', { n: routes }), 'plain'))
  const plugins = (spec.plugins?.required?.length ?? 0) + (spec.plugins?.indexes?.length ?? 0)
  if (plugins) parts.push(badge(tf('插件 {n}', { n: plugins }), 'plain'))
  const skillCount = (spec.skills?.length ?? 0) + (spec.skillLibrary?.length ?? 0)
  if (skillCount) parts.push(badge('Skill ' + skillCount, 'plain'))
  const mcpCount = (spec.mcp?.length ?? 0) + (spec.mcpLibrary?.length ?? 0)
  if (mcpCount) parts.push(badge('MCP ' + mcpCount, 'plain'))
  if (spec.agentRuntime) parts.push(badge(t('Agent 运行环境'), 'plain'))
  if (spec.tools?.deny?.length) parts.push(badge(tf('禁用 {n} 个工具', { n: spec.tools.deny.length }), 'warn plain'))
  return parts.length === 0 ? h('span', { class: 'faint' }, t('空')) : h('div', { class: 'title-line' }, parts)
}

function targetLabel(binding, departments, users) {
  if (binding.target_type === 'tenant') return t('全员')
  if (binding.target_type === 'department') return departments.find(dep => dep.id === binding.target_id)?.name ?? t('已删除的部门')
  return users.find(user => user.id === binding.target_id)?.name ?? t('已删除的成员')
}

function departmentChain(departmentId, departments) {
  const byId = new Map(departments.map(dep => [dep.id, dep]))
  const chain = []
  let current = departmentId
  for (let guard = 0; current && guard < 50; guard += 1) {
    chain.unshift(current)
    current = byId.get(current)?.parent_id ?? null
  }
  return chain
}

/** Profiles that apply to one member, in merge order: tenant → parent depts → dept → personal. */
export function effectiveProfilesForUser(user, profiles, bindings, departments) {
  const profileById = new Map(profiles.map(profile => [profile.id, profile]))
  const deptById = new Map(departments.map(dep => [dep.id, dep]))
  const chain = departmentChain(user.department_id, departments)
  const ordered = [
    ...bindings.filter(binding => binding.target_type === 'tenant').map(binding => ({ binding, sourceType: 'tenant', sourceName: t('全员') })),
    ...chain.flatMap(depId => bindings
      .filter(binding => binding.target_type === 'department' && binding.target_id === depId)
      .map(binding => ({ binding, sourceType: 'department', sourceName: deptById.get(depId)?.name ?? depId }))),
    ...bindings.filter(binding => binding.target_type === 'user' && binding.target_id === user.id)
      .map(binding => ({ binding, sourceType: 'user', sourceName: t('个人') })),
  ]
  const out = []
  const seen = new Set()
  for (const entry of ordered) {
    const profile = profileById.get(entry.binding.profile_id)
    if (!profile || seen.has(profile.id)) continue
    seen.add(profile.id)
    out.push({ profile, ...entry })
  }
  return out
}

// ---------- list ----------

export async function renderList(ctx) {
  const [allProfiles, bindings, departments, users] = await Promise.all([
    api('GET', '/admin/api/profiles?includeArchived=1'), api('GET', '/admin/api/bindings'), api('GET', '/admin/api/departments'), api('GET', '/admin/api/users'),
  ])
  const profiles = allProfiles.filter(profile => !profile.archived_at)
  const archived = allProfiles.filter(profile => profile.archived_at)
  // The list response carries each profile's current spec — no per-profile round trips.
  const specs = new Map(allProfiles.map(profile => [profile.id, profile.spec ?? {}]))
  const writable = ctx.canWrite()
  const restore = async (profile, node) => busy(node, async () => {
    await api('POST', '/admin/api/profiles/' + profile.id + '/restore', {})
    toast(tf('已恢复场景包「{name}」', { name: profile.name }))
    ctx.refresh()
  })
  ctx.render([{ label: t('场景包') }], [
    pageHead({
      title: t('场景包'),
      actions: writable && profiles.length > 0
        ? [
          h('a', { class: 'btn', href: '#/profiles/templates' }, icon('layers'), t('从模板创建')),
          button(t('新建场景包'), { kind: 'primary', iconName: 'plus', onclick: () => createProfileDialog(ctx) }),
        ]
        : [],
    }),
    panel({
      flush: true,
      body: table([
        { label: t('场景包'), cell: profile => h('div', {}, h('div', { class: 'cell-title' }, profile.name), profile.description && h('div', { class: 'cell-sub' }, profile.description)) },
        { label: t('生效范围'), cell: profile => {
          const mine = bindings.filter(binding => binding.profile_id === profile.id)
          return mine.length === 0 ? badge(t('未分配'), 'warn') : mine.map(binding => targetLabel(binding, departments, users)).join('、')
        } },
        { label: t('包含内容'), cell: profile => contentSummary(specs.get(profile.id) ?? {}) },
        { label: t('版本'), cell: profile => h('span', { class: 'num' }, 'v' + profile.current_version) },
        { label: t('更新时间'), cell: profile => timeCell(profile.updated_at) },
        { label: '', className: 'right', cell: profile => writable && h('div', { class: 'row-actions' },
          button(t('分配'), { kind: 'small ghost', onclick: () => assignDialog(ctx, profile, departments, users, bindings.filter(b => b.profile_id === profile.id)) })) },
      ], profiles, {
        onRow: profile => { location.hash = '#/profiles/' + profile.id },
        emptyState: empty({
          iconName: 'layers',
          title: t('暂无场景包'),
          text: t('将模型、工具策略、插件与扩展打包分配给全员或部门，客户端将自动同步'),
          action: writable ? h('div', { class: 'title-line' },
            h('a', { class: 'btn primary', href: '#/profiles/templates' }, icon('layers'), t('使用预置场景模板')),
            button(t('空白新建'), { iconName: 'plus', onclick: () => createProfileDialog(ctx) })) : null,
        }),
      }),
    }),
    archived.length > 0 && h('details', { class: 'panel-details' },
      h('summary', { class: 'section-title' }, tf('已归档场景包（{n}）', { n: archived.length })),
      panel({
        flush: true,
        body: table([
          { label: t('场景包'), cell: profile => h('div', {}, h('div', { class: 'cell-title' }, profile.name), profile.description && h('div', { class: 'cell-sub' }, profile.description)) },
          { label: t('包含内容'), cell: profile => contentSummary(specs.get(profile.id) ?? {}) },
          { label: t('版本'), cell: profile => h('span', { class: 'num' }, 'v' + profile.current_version) },
          { label: t('归档时间'), cell: profile => timeCell(profile.archived_at) },
          { label: '', className: 'right', cell: profile => h('div', { class: 'row-actions' },
            writable && button(t('恢复'), { kind: 'small', onclick: (event) => restore(profile, event.currentTarget) })) },
        ], archived, { onRow: profile => { location.hash = '#/profiles/' + profile.id } }),
      }),
    ),
  ])
}

export async function createProfileDialog(ctx, options = {}) {
  const [departments, users] = await Promise.all([
    api('GET', '/admin/api/departments').catch(() => []),
    api('GET', '/admin/api/users').catch(() => []),
  ])
  const activeUsers = users.filter(user => user.status === 'active')
  const nameError = h('div', { class: 'error', role: 'alert' })
  const name = h('input', { value: options.initialName ?? '', autocomplete: 'off', placeholder: t('例如：通用办公、财务部'), oninput: () => setFieldError(name, nameError, '') })
  const description = h('input', { autocomplete: 'off', placeholder: t('一句话说明给谁用') })
  let template = TEMPLATES[1]
  let assignMode = options.initialTarget ? 'assign' : 'none'
  let assignTargets = options.initialTarget
    ? [{ type: options.initialTarget.type, id: options.initialTarget.type === 'tenant' ? '' : (options.initialTarget.id ?? '') }]
    : []
  const choices = h('div', { class: 'checks' })
  const drawChoices = () => choices.replaceChildren(...TEMPLATES.map(item => h('label', { class: 'check' + (item === template ? ' on' : '') },
    h('input', { type: 'radio', name: 'template', checked: item === template, onchange: () => { template = item; drawChoices() } }),
    h('div', {}, h('div', { class: 'check-title' }, item.label), h('div', { class: 'check-desc' }, item.desc)))))
  drawChoices()
  let submitting = false
  return openDialog({
    title: t('新建场景包'),
    wide: true,
    isDirty: () => name.value !== (options.initialName ?? '') || description.value !== '' || template !== TEMPLATES[1],
    build: (close) => {
      const save = button(assignMode === 'none' ? t('新建并编辑') : t('新建并分配'), { kind: 'primary', onclick: () => {
        if (submitting) return
        submitting = true
        void busy(save, async () => {
          const trimmedName = name.value.trim()
          if (setFieldError(name, nameError, trimmedName === '' ? t('请填写场景包名称') : '')) {
            name.focus()
            return
          }
          const spec = structuredClone(template.spec)
          if (typeof options.applyExtra === 'function') await options.applyExtra(spec)
          let created
          try {
            created = await api('POST', '/admin/api/profiles', { name: trimmedName, description: description.value.trim(), spec })
          } catch (error) {
            if (error?.code === 'profile_name_taken') {
              setFieldError(name, nameError, error.message)
              name.focus()
              return
            }
            throw error
          }
          if (assignMode === 'assign' && assignTargets.length > 0) {
            for (const target of assignTargets) {
              await api('POST', '/admin/api/bindings', {
                profileId: created.id,
                targetType: target.type,
                targetId: target.type === 'tenant' ? '' : target.id,
              })
            }
            toast(assignTargets.length === 1 && assignTargets[0].type === 'tenant'
              ? t('已新建并分配给全员')
              : tf('已新建并分配给 {n} 个对象', { n: assignTargets.length }))
          }
          close(created)
          if (options.stay) ctx.refresh()
          else location.hash = '#/profiles/' + created.id
        }).finally(() => { submitting = false })
      } })
      const assignHost = h('div')
      const updateSave = () => {
        save.textContent = assignMode === 'none' ? t('新建并编辑') : t('新建并分配')
        save.disabled = assignMode === 'assign' && assignTargets.length === 0
      }
      const picker = orgTreePicker({
        orgName: orgDisplayName(ctx.me.organization.name),
        departments,
        users: activeUsers,
        mode: 'multi',
        allowTenant: true,
        allowDepartment: true,
        allowUser: true,
        showSelectedPane: true,
        showInheritance: true,
        compact: true,
        selected: assignTargets,
        onChange: (items) => { assignTargets = items; updateSave() },
      })
      const drawAssign = () => {
        const modeOptions = [
          ['assign', t('现在分配'), t('按组织架构选择全员、部门或成员')],
          ['none', t('暂不分配'), t('新建后在详情页补充配置再分配')],
        ]
        updateSave()
        assignHost.replaceChildren(...[
          h('div', { class: 'checks two' }, modeOptions.map(([value, label, desc]) => h('label', { class: 'check' + (assignMode === value ? ' on' : '') },
            h('input', { type: 'radio', name: 'create-assign', checked: assignMode === value, onchange: () => { assignMode = value; drawAssign() } }),
            h('div', {}, h('div', { class: 'check-title' }, label), h('div', { class: 'check-desc' }, desc))))),
          assignMode === 'assign' && h('div', { class: 'org-picker-wrap' }, picker.element),
        ].filter(Boolean))
      }
      drawAssign()
      return {
        body: [
          options.extraSummary && callout('info', options.extraSummary),
          h('div', { class: 'field-row' }, field(t('名称'), name, null, nameError), field(t('说明'), description)),
          h('div', { class: 'field' }, h('div', { class: 'label' }, t('工具权限模板')), choices),
          h('div', { class: 'field' }, h('div', { class: 'label' }, t('分配范围')), assignHost),
        ].filter(Boolean),
        actions: [
          button(t('取消'), { onclick: () => close() }),
          save,
        ],
      }
    },
  })
}

/** Directly manage profile assignments for one department or one member from their page. */
export async function assignTargetProfilesDialog(ctx, { targetType, targetId, targetName }) {
  const [profiles, bindings, departments] = await Promise.all([
    api('GET', '/admin/api/profiles'), api('GET', '/admin/api/bindings'), api('GET', '/admin/api/departments'),
  ])
  if (profiles.length === 0) {
    return openDialog({
      title: tf('为「{name}」分配场景包', { name: targetName }),
      compact: true,
      build: (close) => ({
        body: empty({ iconName: 'layers', title: t('暂无场景包'), text: t('请先新建场景包，新建时可直接分配给当前对象') }),
        actions: [
          button(t('取消'), { onclick: () => close() }),
          button(t('新建场景包'), { kind: 'primary', iconName: 'plus', onclick: () => {
            close()
            void createProfileDialog(ctx, {
              initialName: targetType === 'department' ? targetName : '',
              initialTarget: { type: targetType, id: targetId, label: targetName },
              stay: true,
            })
          } }),
        ],
      }),
    })
  }
  const directBindings = bindings.filter(binding => binding.target_type === targetType && binding.target_id === targetId)
  const deptById = new Map(departments.map(dep => [dep.id, dep]))
  const inheritedFrom = new Map()
  for (const binding of bindings) {
    if (binding.target_type === 'tenant' && !inheritedFrom.has(binding.profile_id)) {
      inheritedFrom.set(binding.profile_id, t('全员'))
    }
  }
  if (targetType === 'department') {
    const ancestors = departmentChain(targetId, departments).slice(0, -1)
    for (const ancId of ancestors) {
      for (const binding of bindings) {
        if (binding.target_type === 'department' && binding.target_id === ancId && !inheritedFrom.has(binding.profile_id)) {
          inheritedFrom.set(binding.profile_id, deptById.get(ancId)?.name ?? ancId)
        }
      }
    }
  }
  const selected = new Set(directBindings.map(binding => binding.profile_id))
  const initial = new Set(selected)
  return openDialog({
    title: tf('为「{name}」分配场景包', { name: targetName }),
    wide: true,
    isDirty: () => !sameMembers(selected, initial),
    build: (close) => {
      const save = button(t('保存分配'), { kind: 'primary', onclick: () => busy(save, async () => {
        await api('PUT', '/admin/api/bindings', {
          target: { type: targetType, id: targetId }, profileIds: [...selected], baseIds: directBindings.map(binding => binding.id),
        })
        toast(t('已更新分配，在线设备将自动同步'))
        close(true)
        ctx.refresh()
      }) })
      return {
        body: [
          h('p', { class: 'muted' }, targetType === 'department'
            ? t('勾选直接分配给该部门的场景包（下级部门将自动继承）；已继承自全员或上级部门的场景包无需重复勾选')
            : t('勾选单独分配给该成员的场景包；全员与所属部门的场景包将自动生效')),
          h('div', { class: 'checks' }, profiles.map(profile => {
            const inh = inheritedFrom.get(profile.id)
            return h('label', { class: 'check' + (selected.has(profile.id) ? ' on' : '') },
              h('input', { type: 'checkbox', checked: selected.has(profile.id), onchange: (event) => {
                if (event.target.checked) selected.add(profile.id); else selected.delete(profile.id)
                event.target.closest('.check').classList.toggle('on', event.target.checked)
              } }),
              h('div', {},
                h('div', { class: 'check-title title-line' }, profile.name, inh && badge(tf('已继承：{src}', { src: inh }), 'plain')),
                h('div', { class: 'check-desc' }, profile.description || t('无说明'))))
          })),
        ],
        actions: [
          button(t('新建场景包'), { kind: 'ghost', iconName: 'plus', onclick: () => {
            close()
            void createProfileDialog(ctx, {
              initialName: targetType === 'department' ? targetName : '',
              initialTarget: { type: targetType, id: targetId, label: targetName },
              stay: true,
            })
          } }),
          h('span', { class: 'spacer' }),
          button(t('取消'), { onclick: () => close() }),
          save,
        ],
      }
    },
  })
}

// ---------- detail ----------

/** Unsaved drafts per profile, kept while switching tabs or across 401 re-login. */
const drafts = new Map()
const DRAFT_STORAGE_PREFIX = 'dsh-profile-draft:'

function draftContainsCredentials(draft) {
  const servers = draft.spec.mcp
  return Array.isArray(servers) && servers.some(server =>
    [...Object.values(server?.env ?? {}), ...Object.values(server?.headers ?? {})].some(value => value !== '••••••'),
  )
}

function loadStoredDraft(id) {
  try {
    const raw = sessionStorage.getItem(DRAFT_STORAGE_PREFIX + id)
    if (!raw) return undefined
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed === 'object' && typeof parsed.base === 'number' && parsed.spec && typeof parsed.spec === 'object') {
      if (!draftContainsCredentials(parsed)) return parsed
      clearStoredDraft(id)
    }
  } catch { /* storage unavailable or malformed */ }
  return undefined
}

function saveStoredDraft(id, draft) {
  if (draftContainsCredentials(draft)) {
    clearStoredDraft(id)
    return
  }
  try { sessionStorage.setItem(DRAFT_STORAGE_PREFIX + id, JSON.stringify(draft)) } catch { /* ignore */ }
}

function clearStoredDraft(id) {
  try { sessionStorage.removeItem(DRAFT_STORAGE_PREFIX + id) } catch { /* ignore */ }
}

export async function renderDetail(ctx, id, tab = 'config') {
  const [profile, bindings, departments, users, devices] = await Promise.all([
    api('GET', '/admin/api/profiles/' + id), api('GET', '/admin/api/bindings'), api('GET', '/admin/api/departments'), api('GET', '/admin/api/users'), api('GET', '/admin/api/devices'),
  ])
  const saved = profile.versions[0]?.spec ?? {}
  const writable = ctx.canWrite()
  const archived = Boolean(profile.archived_at)
  const editable = writable && !archived
  let draft = editable ? drafts.get(id) : undefined
  if (draft === undefined || draft.base !== profile.current_version) {
    const stored = editable ? loadStoredDraft(id) : undefined
    draft = stored !== undefined && stored.base === profile.current_version
      ? stored
      : { base: profile.current_version, spec: structuredClone(saved), name: profile.name, description: profile.description ?? '' }
    if (editable) drafts.set(id, draft)
  }
  const mine = bindings.filter(binding => binding.profile_id === id)
  const scope = '#/profiles/' + id
  const isDirty = () => !archived && (stableJson(draft.spec) !== stableJson(saved) || draft.name !== profile.name || draft.description !== (profile.description ?? ''))
  const modelsDirty = () => stableJson(draft.spec.models ?? null) !== stableJson(saved.models ?? null)
  const toolsDirty = () => stableJson(draft.spec.tools ?? null) !== stableJson(saved.tools ?? null)
  const extensionsDirty = () => stableJson({ p: draft.spec.plugins ?? null, s: draft.spec.skills ?? null, sl: draft.spec.skillLibrary ?? null, m: draft.spec.mcp ?? null, ml: draft.spec.mcpLibrary ?? null })
    !== stableJson({ p: saved.plugins ?? null, s: saved.skills ?? null, sl: saved.skillLibrary ?? null, m: saved.mcp ?? null, ml: saved.mcpLibrary ?? null })
  const advancedDirty = () => stableJson({ u: draft.spec.updates ?? null, o: draft.spec.offline ?? null, ar: draft.spec.agentRuntime ?? null })
    !== stableJson({ u: saved.updates ?? null, o: saved.offline ?? null, ar: saved.agentRuntime ?? null })

  const saveNote = h('input', { placeholder: t('备注本次修改（选填，记入版本历史）'), autocomplete: 'off' })
  const validity = h('span', { class: 'muted' })
  let validateTimer
  const savebar = h('div', { class: 'savebar hidden', role: 'region', 'aria-label': t('未保存的修改') },
    h('span', { class: 'savebar-dot', 'aria-hidden': 'true' }), h('span', {}, t('有未保存的修改')), validity, h('span', { class: 'spacer' }), saveNote,
    button(t('放弃修改'), { onclick: () => { drafts.delete(id); clearStoredDraft(id); ctx.setDirty(false); ctx.refresh() } }),
    button(tf('保存为 v{n}', { n: profile.current_version + 1 }), { kind: 'primary', onclick: (event) => busy(event.currentTarget, async () => {
      let savedProfile
      try {
        savedProfile = await api('PUT', '/admin/api/profiles/' + id, {
          baseVersion: profile.current_version,
          spec: draft.spec,
          note: saveNote.value,
          name: draft.name,
          description: draft.description,
        })
      } catch (error) {
        if (error.code === 'profile_conflict') {
          const latestVersion = error.currentVersion ?? (profile.current_version + 1)
          openDialog({
            title: t('场景包已被其他管理员更新'),
            compact: true,
            build: (close) => ({
              body: [h('p', {}, tf('你正在基于 v{base} 编辑，当前最新版本为 v{latest}。重新载入将放弃当前未保存的修改；你也可以保留草稿后手动核对。', { base: profile.current_version, latest: latestVersion }))],
              actions: [
                button(t('保留当前修改'), { onclick: () => close() }),
                button(t('重新载入最新内容'), { kind: 'primary', onclick: () => { drafts.delete(id); ctx.setDirty(false); close(true); ctx.refresh() } }),
              ],
            }),
          })
          return
        }
        throw error
      }
      drafts.delete(id)
      clearStoredDraft(id)
      ctx.setDirty(false)
      toast(
        mine.length === 0
          ? tf('已保存为 v{n}，分配后将自动同步至客户端', { n: savedProfile.current_version })
          : tf('已保存为 v{n}，在线设备将自动同步', { n: savedProfile.current_version }),
        '',
        mine.length === 0 && location.hash !== scope + '/assign' ? { label: t('去分配'), href: scope + '/assign' } : null,
      )
      ctx.refresh()
    }) }))
  const tabsHost = h('div')
  const normalizedTab = tab === 'config' || tab === 'core' ? 'models' : tab === 'history' || tab === 'json' ? 'advanced' : tab
  const drawTabs = () => {
    const tabItems = [
      { id: 'models', label: t('模型'), href: scope + '/models', dirty: modelsDirty() },
      { id: 'tools', label: t('工具权限'), href: scope + '/tools', dirty: toolsDirty() },
      { id: 'extensions', label: t('插件、Skill 与 MCP'), href: scope + '/extensions', dirty: extensionsDirty() },
      { id: 'assign', label: t('分配与生效'), href: scope + '/assign', count: mine.length },
      { id: 'advanced', label: t('高级与历史'), href: scope + '/advanced', count: profile.versions.length, dirty: advancedDirty() },
    ]
    tabsHost.replaceChildren(tabs(tabItems, normalizedTab))
  }
  const changed = () => {
    const value = isDirty()
    if (value) saveStoredDraft(id, draft)
    else clearStoredDraft(id)
    savebar.classList.toggle('hidden', !value || !editable)
    ctx.setDirty(value, scope)
    drawTabs()
    clearTimeout(validateTimer)
    validateTimer = setTimeout(async () => {
      if (!savebar.isConnected) return
      try {
        const result = await api('POST', '/admin/api/profiles/validate', draft.spec)
        if (!savebar.isConnected) return
        validity.textContent = result.ok ? '' : tf('有问题：{path} {reason}', { path: result.path, reason: result.reason })
        validity.className = result.ok ? 'muted' : 'error'
      } catch (error) {
        if (!savebar.isConnected || error?.status === 401) return
        validity.textContent = tf('有问题：{path} {reason}', { path: '', reason: error.message })
        validity.className = 'error'
      }
    }, 300)
  }

  const reach = mine.reduce((set, binding) => {
    for (const user of users.filter(item => item.status === 'active')) {
      if (binding.target_type === 'tenant' || (binding.target_type === 'user' && user.id === binding.target_id)
        || (binding.target_type === 'department' && inDepartment(user.department_id, binding.target_id, departments))) set.add(user.id)
    }
    return set
  }, new Set())

  let body
  if (normalizedTab === 'assign') body = assignTab(ctx, profile, mine, departments, users, devices, reach)
  else if (normalizedTab === 'tools') body = toolsTab(draft, changed, editable)
  else if (normalizedTab === 'extensions') {
    const librarySkills = await api('GET', '/admin/api/skills').catch(() => [])
    body = extensionsTab(draft, changed, editable, librarySkills)
  }
  else if (normalizedTab === 'advanced') body = advancedTab(ctx, profile, users, draft, changed, editable, tab === 'json')
  else {
    const catalog = ctx.me.gateway === 'direct' ? await api('GET', '/admin/api/catalog') : { upstreams: [], models: [] }
    body = modelsTab(ctx, draft, changed, editable, catalog)
  }

  const archiveProfile = async () => {
    if (mine.length > 0) {
      toast(t('该场景包仍有生效分配，请先在「分配与生效」中移除所有分配后再归档'), 'bad')
      return
    }
    if (!await confirmAction({ title: tf('归档「{name}」？', { name: profile.name }), text: t('归档后将从列表隐藏，并锁定编辑与分配。历史版本与审计记录会保留，可随时恢复'), confirmLabel: t('归档') })) return
    await busy(null, async () => {
      await api('POST', '/admin/api/profiles/' + id + '/archive', {})
      drafts.delete(id)
      ctx.setDirty(false)
      toast(tf('已归档场景包「{name}」', { name: profile.name }))
      ctx.refresh()
    })
  }
  const restoreCurrent = async (node) => busy(node, async () => {
    await api('POST', '/admin/api/profiles/' + id + '/restore', {})
    toast(tf('已恢复场景包「{name}」', { name: profile.name }))
    ctx.refresh()
  })

  const head = pageHead({
    title: draft.name,
    badges: [
      badge('v' + profile.current_version, 'plain'),
      archived ? badge(t('已归档'), 'warn') : mine.length === 0 ? badge(t('未分配'), 'warn') : badge(tf('覆盖 {n} 人', { n: reach.size }), 'plain'),
    ],
    actions: writable
      ? (archived
        ? [button(t('恢复场景包'), { kind: 'primary', onclick: (event) => restoreCurrent(event.currentTarget) })]
        : [
            button(t('编辑名称'), { iconName: 'edit', onclick: () => renameDialog(draft, () => {
              const h1 = head.querySelector('h1')
              if (h1) h1.textContent = draft.name
              const crumbHere = document.querySelector('.crumbs .here')
              if (crumbHere) crumbHere.textContent = draft.name
              changed()
            }) }),
            button(t('归档'), { kind: 'ghost', onclick: () => archiveProfile() }),
          ])
      : [],
  })
  ctx.render([{ label: t('场景包'), href: '#/profiles' }, { label: draft.name }], [
    head,
    archived && callout('warn', t('该场景包已归档，当前仅支持查看。点击「恢复场景包」可重新启用编辑与分配')),
    tabsHost,
    body,
    savebar,
  ])
  changed()
}

function inDepartment(userDepartment, target, departments) {
  const byId = new Map(departments.map(dep => [dep.id, dep]))
  let current = userDepartment
  for (let guard = 0; current && guard < 50; guard += 1) {
    if (current === target) return true
    current = byId.get(current)?.parent_id ?? null
  }
  return false
}

function renameDialog(draft, onUpdate) {
  const nameError = h('div', { class: 'error', role: 'alert' })
  const name = h('input', { value: draft.name, oninput: () => setFieldError(name, nameError, '') })
  const description = h('input', { value: draft.description, placeholder: t('一句话说明给谁用') })
  return openDialog({
    title: t('编辑名称与说明'),
    compact: true,
    isDirty: () => name.value !== draft.name || description.value !== draft.description,
    build: (close) => {
      const apply = button(t('确定'), { kind: 'primary', onclick: () => {
        const trimmed = name.value.trim()
        if (setFieldError(name, nameError, trimmed === '' ? t('请填写场景包名称') : '')) {
          name.focus()
          return
        }
        draft.name = trimmed
        draft.description = description.value.trim()
        onUpdate()
        close(true)
        toast(t('名称已修改，保存后生效'))
      } })
      name.addEventListener('keydown', (event) => { if (event.key === 'Enter') { event.preventDefault(); apply.click() } })
      return {
        body: [field(t('名称'), name, null, nameError), field(t('说明'), description)],
        actions: [button(t('取消'), { onclick: () => close() }), apply],
      }
    },
  })
}

// ---------- models and tool permissions ----------

function chips(values, onRemove, writable) {
  return h('div', {}, values.map(value => h('span', { class: 'chip' }, value, writable && h('button', { type: 'button', title: tf('移除 {name}', { name: value }), onclick: () => onRemove(value) }, icon('x')))))
}

function addRow(placeholder, onAdd, writable, validate) {
  if (!writable) return null
  const input = h('input', { placeholder, autocomplete: 'off' })
  const error = h('div', { class: 'error' })
  const add = () => {
    const value = input.value.trim()
    if (value === '') return
    const problem = validate?.(value)
    if (problem) { error.textContent = problem; return }
    error.textContent = ''
    onAdd(value)
    input.value = ''
  }
  input.addEventListener('keydown', (event) => { if (event.key === 'Enter') { event.preventDefault(); add() } })
  return h('div', {}, h('div', { class: 'inline-add' }, input, button(t('添加'), { onclick: add })), error)
}

function modelsTab(ctx, draft, changed, writable, catalog) {
  const spec = draft.spec
  const host = h('div')
  const gatewayCredential = ctx.me.gatewayCredential ?? 'DSH_ORG_GATEWAY_KEY'
  const catalogById = new Map(catalog.models.map(model => [model.id, model]))
  const providerNames = catalogProviderNames(catalog)
  const redraw = () => { changed(); host.replaceChildren(content()) }

  const content = () => {
    const rows = Object.entries(spec.models?.providers ?? {}).flatMap(([key, route]) => route.models.map(model => {
      const entry = isCatalogRoute(ctx, route, gatewayCredential) ? catalogById.get(model.id) : undefined
      return { key, route, model, entry }
    }))
    const defaultValue = spec.models?.default
    const defaultInput = select(
      [['', t('不指定')], ...rows.map(({ key, route, model, entry }) =>
        [key + '\u0000' + model.id, (providerNames.get(entry?.upstreamId) ?? route.displayName ?? key) + '：' + (entry?.name ?? model.name ?? model.id)])],
      defaultValue ? defaultValue.provider + '\u0000' + defaultValue.model : '',
      value => {
        if (value === '') delete spec.models.default
        else {
          const [provider, model] = value.split('\u0000')
          spec.models.default = { provider, model }
        }
        changed()
      }, t('默认模型'))
    defaultInput.disabled = !writable
    return panel({
      title: t('模型'),
      description: t('从服务商目录选择员工可用的模型，并设置新会话默认模型'),
      actions: writable && ctx.me.gateway === 'direct'
        ? [button(t('选择模型'), { kind: 'small', iconName: 'cpu', onclick: () => busy(null, () => pickFromCatalog(ctx, spec, gatewayCredential, catalog, redraw)) })]
        : [],
      body: [
        ctx.me.gateway !== 'direct' && callout('info', t('从模型库选择模型需启用服务端内置托管（DSH_GATEWAY=direct）；现有模型配置仍可查看或移除')),
        rows.length === 0
          ? h('p', { class: 'muted' }, t('未指定模型。员工需在客户端自行配置模型与 API Key'))
          : [
            table([
              { label: t('模型'), cell: ({ model, entry }) => {
                const effective = entry ?? model
                const input = effective.input ?? []
                const hasReasoning = effective.reasoningEfforts != null && effective.reasoningEfforts !== false
                return h('div', {},
                  h('div', { class: 'title-line' },
                    effective.name ?? model.id,
                    input.includes('image') && badge(t('图片'), 'plain'),
                    hasReasoning && badge(t('推理'), 'plain')),
                  h('div', { class: 'cell-sub mono' }, model.id))
              } },
              { label: t('服务商'), cell: ({ entry, route, key }) => entry
                ? (providerNames.get(entry.upstreamId) ?? entry.upstreamId)
                : h('div', {}, route.displayName ?? key, h('div', { class: 'cell-sub' }, t('自定义路由'))) },
              { label: t('上下文'), className: 'num', cell: ({ model, entry }) => {
                const effective = entry ?? model
                return h('div', {},
                  effective.contextWindow ? contextTokens(effective.contextWindow) : '—',
                  effective.maxTokens ? h('div', { class: 'cell-sub' }, tf('输出 {n}', { n: contextTokens(effective.maxTokens) })) : null)
              } },
              { label: '', className: 'right', cell: ({ key, model }) => writable && button(t('移除'), { kind: 'small ghost', onclick: () => {
                replaceRouteModels(spec, key, spec.models.providers[key].models.filter(item => item.id !== model.id))
                redraw()
              } }) },
            ], rows),
            h('div', { class: 'subsection' }, field(t('新会话默认模型'), defaultInput)),
          ],
      ],
    })
  }
  host.append(content())
  return host
}

function toolsTab(draft, changed, writable) {
  const spec = draft.spec
  const host = h('div')
  const redraw = () => { changed(); host.replaceChildren(content()) }
  const content = () => panel({
    title: t('工具权限'),
    description: t('勾选的工具将被禁止调用；模型收到拦截提示后不会继续执行'),
    body: [
      ...TOOL_GROUPS.map(group => h('div', {}, h('div', { class: 'section-title' }, group.title), h('div', { class: 'checks' }, group.tools.map(tool => {
        const on = tool.id.every(name => spec.tools?.deny?.includes(name))
        return h('label', { class: 'check' + (on ? ' on' : '') },
          h('input', { type: 'checkbox', checked: on, disabled: !writable, onchange: (event) => {
            spec.tools ??= {}
            const deny = new Set(spec.tools.deny ?? [])
            for (const name of tool.id) {
              if (event.target.checked) deny.add(name)
              else deny.delete(name)
            }
            spec.tools.deny = [...deny]
            if (spec.tools.deny.length === 0) delete spec.tools.deny
            redraw()
          } }),
          h('div', {}, h('div', { class: 'check-title' }, tf('禁用{space}{label}', { space: /^[A-Za-z]/.test(tool.label) ? ' ' : '', label: tool.label })), h('div', { class: 'check-desc' }, tool.desc)))
      })))),
      h('div', { class: 'field' }, h('div', { class: 'label' }, t('其他禁用的工具')),
        chips((spec.tools?.deny ?? []).filter(name => !KNOWN_TOOLS.has(name)), (name) => { spec.tools.deny = spec.tools.deny.filter(item => item !== name); redraw() }, writable),
        addRow(t('输入工具名，例如 job_kill'), (name) => { spec.tools ??= {}; spec.tools.deny = [...new Set([...(spec.tools.deny ?? []), name])]; redraw() }, writable,
          value => (/^[a-z][a-z0-9_]*$/.test(value) ? undefined : t('工具名仅支持小写字母、数字和下划线')))),
      field(t('拦截提示'), h('input', { value: spec.tools?.message ?? '', disabled: !writable, placeholder: t('该工具已被管理员禁用。'), oninput: (event) => {
        spec.tools ??= {}
        if (event.target.value === '') delete spec.tools.message; else spec.tools.message = event.target.value
        changed()
      } }), t('工具被拦截时返回给模型的提示，模型会据此向员工说明原因')),
    ],
  })
  host.append(content())
  return host
}

function extractSkillMeta(skill) {
  const md = String(skill.files?.['SKILL.md'] ?? '')
  const fm = md.match(/^---\r?\n([\s\S]*?)\r?\n---/)
  let description = ''
  if (fm !== null) {
    const block = fm[1].match(/^description:\s*[|>][-+]?\s*\r?\n((?:[ \t]+.*\r?\n?)+)/m)
    if (block) {
      description = block[1].split(/\r?\n/).map(line => line.trim()).filter(Boolean).join(' ').slice(0, 500)
    } else {
      const line = fm[1].match(/^description:\s*(.+)$/m)
      if (line) {
        const raw = line[1].trim()
        if (!/^[|>][-+]?$/.test(raw)) description = raw.replace(/^(['"])(.*)\1$/, '$2').slice(0, 500)
      }
    }
  }
  const heading = md.match(/^#\s+(.+)$/m)
  const title = (heading ? heading[1].trim() : skill.name).slice(0, 120) || skill.name
  return { title, description }
}

async function promoteInlineSkill(skill, spec, libraryRef, redraw) {
  const id = String(skill.name ?? '').trim()
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(id)) {
    toast(t('Skill ID 只能包含小写字母、数字和 . _ -，且以字母或数字开头'), 'bad')
    return
  }
  const { title, description } = extractSkillMeta(skill)
  let promoted = null
  let reused = false
  try {
    promoted = await api('PUT', '/admin/api/skills/' + encodeURIComponent(id), {
      createOnly: true,
      title,
      description,
      distribution: 'profile',
      files: skill.files,
    })
  } catch (error) {
    if (error?.code !== 'skill_id_taken') throw error
    const ok = await confirmAction({
      title: tf('Skill 库中已存在「{id}」', { id }),
      text: t('是否将此场景包改为引用 Skill 库中的现有版本，并移除内嵌副本？'),
      confirmLabel: t('改用 Skill 库版本'),
      danger: false,
    })
    if (!ok) return
    reused = true
  }
  if (promoted) {
    libraryRef.items = [...libraryRef.items.filter(item => item.id !== promoted.id), { ...promoted, files: Object.keys(promoted.files ?? {}) }]
  } else {
    libraryRef.items = await api('GET', '/admin/api/skills').catch(() => libraryRef.items)
  }
  spec.skills = (spec.skills ?? []).filter(item => item !== skill)
  if (spec.skills.length === 0) delete spec.skills
  spec.skillLibrary = [...new Set([...(spec.skillLibrary ?? []), id])]
  redraw()
  toast(reused
    ? tf('已改用 Skill 库中的「{name}」，请保存场景包生效', { name: id })
    : tf('已将「{name}」转入 Skill 库并建立引用，请保存场景包生效', { name: id }))
}

function extensionsTab(draft, changed, writable, librarySkills = []) {
  const spec = draft.spec
  const libraryRef = { items: librarySkills }
  const host = h('div')
  const redraw = () => { changed(); host.replaceChildren(...sections()) }
  const sections = () => {
    const skillById = new Map(libraryRef.items.map(item => [item.id, item]))
    const globalSkills = libraryRef.items.filter(item => item.distribution === 'everyone')
    return [
    // plugins
    panel({
      title: t('插件'),
      body: [
        h('div', { class: 'section-title' }, t('插件索引')),
        h('p', { class: 'section-desc' }, t('添加到员工「发现」页的额外插件索引；公司插件市场会自动置顶，无需重复填写')),
        chips(spec.plugins?.indexes ?? [], (url) => { spec.plugins.indexes = spec.plugins.indexes.filter(item => item !== url); redraw() }, writable),
        addRow('https://example.com/index.json', (url) => { spec.plugins ??= {}; spec.plugins.indexes = [...new Set([...(spec.plugins.indexes ?? []), url])]; redraw() }, writable,
          value => (/^https?:\/\/[^\s#]+$/.test(value) ? undefined : t('请填写以 http:// 或 https:// 开头的完整地址'))),
        h('div', { class: 'section-title split' }, t('必装插件'), writable && button(t('从插件市场选择'), { kind: 'small', iconName: 'store', onclick: () => pickFromMarket(spec, redraw) })),
        h('p', { class: 'section-desc' }, t('需指定精确版本（如 dsh-im@1.2.3），将自动安装到员工电脑')),
        table([
          { label: t('插件'), cell: plugin => h('span', { class: 'mono' }, plugin.name) },
          { label: t('版本'), cell: plugin => h('span', { class: 'mono' }, plugin.spec.slice(plugin.name.length + 1) || plugin.spec) },
          { label: '', className: 'right', cell: plugin => writable && button('', { kind: 'ghost icon-only small', iconName: 'x', title: tf('移除 {name}', { name: plugin.name }), onclick: () => { spec.plugins.required = spec.plugins.required.filter(item => item !== plugin); redraw() } }) },
        ], spec.plugins?.required ?? [], { emptyState: h('p', { class: 'faint' }, t('暂无必装插件')) }),
        addRow(t('例如：dsh-im@1.2.3'), (value) => {
          const at = value.lastIndexOf('@')
          spec.plugins ??= {}
          spec.plugins.required = [...(spec.plugins.required ?? []).filter(item => item.name !== value.slice(0, at)), { name: value.slice(0, at), spec: value }]
          redraw()
        }, writable, value => (/^(@[a-z0-9._-]+\/)?[a-z0-9._-]+@\d+\.\d+\.\d+(-[\w.-]+)?$/i.test(value) ? undefined : t('请按「插件名@完整版本号」格式填写，例如 dsh-im@1.2.3（Git 仓库请在 JSON 中配置）'))),
        h('div', { class: 'section-title' }, t('禁止的插件')),
        h('p', { class: 'section-desc' }, t('已安装的将自动卸载，且禁止员工再次安装')),
        chips(spec.plugins?.blocked ?? [], (name) => { spec.plugins.blocked = spec.plugins.blocked.filter(item => item !== name); redraw() }, writable),
        addRow(t('插件名'), (name) => { spec.plugins ??= {}; spec.plugins.blocked = [...new Set([...(spec.plugins.blocked ?? []), name])]; redraw() }, writable),
        h('div', { class: 'section-title' }, t('npm 源')),
        h('p', { class: 'section-desc' }, t('留空则继承「插件市场 → 镜像与源设置」中的组织默认源')),
        h('input', { value: spec.plugins?.registry ?? '', disabled: !writable, placeholder: 'https://npm.example.com/', oninput: (event) => {
          spec.plugins ??= {}
          if (event.target.value === '') delete spec.plugins.registry; else spec.plugins.registry = event.target.value
          changed()
        } }),
        h('div', { class: 'section-title' }, t('备用镜像源')),
        h('p', { class: 'section-desc' }, t('主 npm 源不可用时按顺序尝试；如需继承组织设置请保持未覆盖')),
        h('label', { class: 'check' },
          h('input', {
            type: 'checkbox',
            checked: Array.isArray(spec.plugins?.fallbackRegistries),
            disabled: !writable,
            onchange: (event) => {
              spec.plugins ??= {}
              if (event.target.checked) spec.plugins.fallbackRegistries ??= []
              else delete spec.plugins.fallbackRegistries
              if (Object.keys(spec.plugins).length === 0) delete spec.plugins
              redraw()
            },
          }),
          t('覆盖组织默认备用镜像（留空列表将严格禁止回退）')),
        Array.isArray(spec.plugins?.fallbackRegistries)
          ? [
              chips(spec.plugins.fallbackRegistries, (url) => {
                spec.plugins.fallbackRegistries = spec.plugins.fallbackRegistries.filter(item => item !== url)
                redraw()
              }, writable),
              addRow('https://registry.npmmirror.com/', (url) => {
                spec.plugins ??= {}
                spec.plugins.fallbackRegistries = [...new Set([...(spec.plugins.fallbackRegistries ?? []), url])]
                redraw()
              }, writable, value => (/^https?:\/\/[^\s#]+$/.test(value) ? undefined : t('请填写以 http:// 或 https:// 开头的完整地址'))),
            ]
          : h('p', { class: 'faint' }, t('当前继承「插件市场 → 镜像与源设置」中的组织默认备用源')),
      ],
    }),
    // skills
    panel({
      title: 'Skill',
      description: t('随场景包自动下发至员工电脑，不会覆盖员工同名的个人 Skill'),
      actions: writable ? [
        button(t('从 Skill 库选择'), { kind: 'small', iconName: 'book', onclick: () => pickSkillFromLibrary(spec, libraryRef, redraw) }),
        button(t('新建内嵌 Skill'), { kind: 'small', iconName: 'plus', onclick: () => {
          spec.skills ??= []
          let name = 'new-skill'
          for (let n = 2; spec.skills.some(skill => skill.name === name); n += 1) name = 'new-skill-' + n
          spec.skills.push({ name, files: { 'SKILL.md': tf('---\nname: {name}\ndescription: 一句话说明什么时候用它\n---\n\n', { name }) } })
          redraw()
        } }),
      ] : [],
      body: [
        globalSkills.length > 0 && callout('info', h('span', {},
          tf('以下 {n} 个 Skill 已在 Skill 库中设为「全员下发」：', { n: globalSkills.length }),
          ...globalSkills.flatMap((item, index) => [index > 0 && '、', h('a', { href: '#/skills/' + encodeURIComponent(item.id) }, item.title)]),
          ' ',
          h('a', { href: '#/skills' }, t('前往 Skill 库调整')))),
        (spec.skillLibrary ?? []).length > 0 && table([
          { label: 'Skill', cell: id => h('div', {},
            h('a', { class: 'cell-title', href: '#/skills/' + encodeURIComponent(id) }, skillById.get(id)?.title ?? id),
            h('div', { class: 'cell-sub mono' }, id)) },
          { label: t('来源'), cell: id => badge(skillById.has(id) ? t('Skill 库 · v{n}').replace('{n}', String(skillById.get(id).version)) : t('库中已删除'), skillById.has(id) ? 'plain' : 'warn') },
          { label: '', className: 'right', cell: id => writable && button('', { kind: 'ghost icon-only small', iconName: 'x', title: tf('移除 {name}', { name: id }), onclick: () => {
            spec.skillLibrary = spec.skillLibrary.filter(item => item !== id)
            if (spec.skillLibrary.length === 0) delete spec.skillLibrary
            redraw()
          } }) },
        ], spec.skillLibrary ?? []),
        ...(spec.skills ?? []).map(skill => h('div', { class: 'subsection' },
          h('div', { class: 'subsection-head' }, icon('book'),
            h('input', { value: skill.name, disabled: !writable, 'aria-label': t('Skill 名称'), class: 'mono', oninput: (event) => { skill.name = event.target.value; changed() } }),
            Object.keys(skill.files).length > 1 && h('span', { class: 'faint' }, tf('另含 {n} 个附带文件，可在「高级与历史 → JSON」中编辑', { n: Object.keys(skill.files).length - 1 })),
            writable && button(t('转入 Skill 库'), { kind: 'small ghost', onclick: (event) => busy(event.currentTarget, () => promoteInlineSkill(skill, spec, libraryRef, redraw)) }),
            writable && button(t('移除'), { kind: 'small ghost', onclick: () => { spec.skills = spec.skills.filter(item => item !== skill); if (spec.skills.length === 0) delete spec.skills; redraw() } })),
          h('textarea', { class: 'skill', disabled: !writable, 'aria-label': tf('{name} 的 SKILL.md', { name: skill.name }), value: skill.files['SKILL.md'] ?? '', oninput: (event) => { skill.files['SKILL.md'] = event.target.value; changed() } }))),
        (spec.skillLibrary ?? []).length === 0 && (spec.skills ?? []).length === 0 && h('p', { class: 'muted' }, t('暂无场景包专属 Skill')),
      ],
    }),
    // mcp
    panel({
      title: 'MCP',
      description: t('随场景包自动同步到员工客户端；若与 MCP 库同名，以场景包配置为准'),
      actions: writable ? [
        button(t('从 MCP 库选择'), { kind: 'small', iconName: 'plug', onclick: () => pickMcpFromLibrary(spec, redraw) }),
        button(t('粘贴 JSON'), { kind: 'small', iconName: 'copy', onclick: () => pasteMcpToProfile(spec, redraw) }),
      ] : [],
      body: table([
        { label: 'MCP', cell: server => h('span', { class: 'mono cell-title' }, server.name) },
        { label: t('协议'), cell: server => badge(server.library ? t('MCP 库') : server.transport === 'streamable-http' ? 'Streamable HTTP' : 'Stdio', 'plain') },
        { label: t('服务地址 / 命令'), className: 'wrap', cell: server => server.library
          ? h('a', { href: '#/mcps' }, t('同步自 MCP 库'))
          : h('span', { class: 'mono' }, server.transport === 'streamable-http' ? server.url : [server.command, ...(server.args ?? [])].join(' ')) },
        { label: '', className: 'right', cell: server => writable && button('', { kind: 'ghost icon-only small', iconName: 'x', title: tf('移除 {name}', { name: server.name }), onclick: () => {
          if (server.library) {
            spec.mcpLibrary = spec.mcpLibrary.filter(id => id !== server.name)
            if (spec.mcpLibrary.length === 0) delete spec.mcpLibrary
          } else {
            spec.mcp = spec.mcp.filter(item => item !== server)
            if (spec.mcp.length === 0) delete spec.mcp
          }
          redraw()
        } }) },
      ], [...(spec.mcpLibrary ?? []).map(name => ({ name, library: true })), ...(spec.mcp ?? [])], { emptyState: h('p', { class: 'faint' }, t('暂无场景包专属 MCP')) }),
    }),
    ]
  }
  host.replaceChildren(...sections())
  return host
}

async function pickSkillFromLibrary(spec, libraryRef, redraw) {
  const list = await api('GET', '/admin/api/skills')
  libraryRef.items = list
  const inline = new Set((spec.skills ?? []).map(item => item.name))
  const chosen = new Set(spec.skillLibrary ?? [])
  const initial = new Set(chosen)
  const distLabels = { profile: t('按场景包下发'), everyone: t('全员下发'), optional: t('员工自选') }
  let query = ''
  const picked = await openDialog({
    title: t('从 Skill 库选择'),
    wide: true,
    isDirty: () => !sameMembers(chosen, initial),
    build: (close) => {
      const listHost = h('div', { class: 'preset-picker-list' })
      const drawList = () => {
        const q = query.trim().toLowerCase()
        const matched = list.filter(item => q === ''
          || item.id.toLowerCase().includes(q)
          || item.title.toLowerCase().includes(q)
          || (item.description ?? '').toLowerCase().includes(q))
        if (matched.length === 0) {
          listHost.replaceChildren(h('p', { class: 'muted' }, t('没有匹配的 Skill')))
          return
        }
        listHost.replaceChildren(h('div', { class: 'checks' }, matched.map(item => h('label', { class: 'check' + (chosen.has(item.id) || inline.has(item.id) ? ' on' : '') },
          h('input', { type: 'checkbox', checked: chosen.has(item.id) || inline.has(item.id), disabled: inline.has(item.id), onchange: (event) => {
            if (event.target.checked) chosen.add(item.id); else chosen.delete(item.id)
            event.target.closest('.check').classList.toggle('on', event.target.checked)
          } }),
          h('div', {},
            h('div', { class: 'check-title title-line' }, item.title, badge(distLabels[item.distribution] ?? item.distribution, 'plain')),
            item.description && h('div', { class: 'check-desc' }, item.description),
            h('div', { class: 'cell-sub mono' }, item.id + ' / ' + tf('{n} 个文件', { n: item.files.length })))))))
      }
      drawList()
      return {
        body: list.length === 0
          ? empty({ iconName: 'book', title: t('Skill 库为空'), text: t('请先在 Skill 库中新建或导入 Skill，再在此按场景包下发'), action: h('a', { class: 'btn', href: '#/skills', onclick: () => close() }, t('前往 Skill 库')) })
          : [
            h('p', { class: 'muted' }, t('勾选的 Skill 将按引用随此场景包下发，在 Skill 库更新后自动同步')),
            h('div', { class: 'preset-picker-bar' }, searchBox(t('搜索 Skill 库（名称、ID、简介）'), (value) => { query = value; drawList() })),
            listHost,
          ],
        actions: list.length === 0 ? [] : [button(t('取消'), { onclick: () => close() }), button(t('确定'), { kind: 'primary', onclick: () => close(true) })],
      }
    },
  })
  if (!picked) return
  if (chosen.size > 0) spec.skillLibrary = [...chosen]
  else delete spec.skillLibrary
  redraw()
}

async function pickMcpFromLibrary(spec, redraw) {
  const list = await api('GET', '/admin/api/mcps')
  const inline = new Set((spec.mcp ?? []).map(item => item.name))
  const chosen = new Set(spec.mcpLibrary ?? [])
  const initial = new Set(chosen)
  const picked = await openDialog({
    title: t('从 MCP 库选择'),
    wide: true,
    isDirty: () => !sameMembers(chosen, initial),
    build: (close) => ({
      body: list.length === 0
        ? empty({ iconName: 'plug', title: t('MCP 库为空'), text: t('请先在 MCP 库中添加服务，或直接粘贴 mcpServers JSON'), action: h('a', { class: 'btn', href: '#/mcps', onclick: () => close() }, t('前往 MCP 库')) })
        : [
          h('p', { class: 'muted' }, t('勾选的 MCP 服务将随此场景包自动同步到对应成员的客户端')),
          h('div', { class: 'checks' }, list.map(item => h('label', { class: 'check' + (chosen.has(item.id) || inline.has(item.id) ? ' on' : '') },
            h('input', { type: 'checkbox', checked: chosen.has(item.id) || inline.has(item.id), disabled: inline.has(item.id), onchange: (event) => {
              if (event.target.checked) chosen.add(item.id); else chosen.delete(item.id)
              event.target.closest('.check').classList.toggle('on', event.target.checked)
            } }),
            h('div', {}, h('div', { class: 'check-title' }, item.title, item.config.enabled === false && badge(t('已停用'), 'warn')), h('div', { class: 'check-desc mono' }, item.id + ' / ' + item.config.transport))))),
        ],
      actions: list.length === 0 ? [] : [button(t('取消'), { onclick: () => close() }), button(t('确定'), { kind: 'primary', onclick: () => close(true) })],
    }),
  })
  if (!picked) return
  if (chosen.size > 0) spec.mcpLibrary = [...chosen]
  else delete spec.mcpLibrary
  redraw()
}

function pasteMcpToProfile(spec, redraw) {
  const input = h('textarea', { class: 'paste-area', rows: 6, placeholder: '{\n  "mcpServers": {\n    "context7": { "url": "https://mcp.context7.com/mcp" }\n  }\n}' })
  const error = h('div', { class: 'error' })
  return openDialog({
    title: t('粘贴 MCP JSON 到场景包'),
    wide: true,
    isDirty: () => input.value.trim() !== '',
    build: (close) => {
      const apply = button(t('添加到场景包'), { kind: 'primary', onclick: () => {
        const parsed = parseMcpJson(input.value)
        if (!parsed) { error.textContent = t('未识别出有效的 mcpServers JSON，请检查格式'); return }
        const byName = new Map((spec.mcp ?? []).map(item => [item.name, item]))
        for (const entry of parsed) byName.set(entry.name, entry.config)
        spec.mcp = [...byName.values()]
        close(true)
        redraw()
        toast(tf('已添加 {n} 个 MCP 服务，保存场景包后生效', { n: parsed.length }))
      } })
      return { body: [field(t('MCP 配置 JSON'), input, t('兼容标准 mcpServers 格式'), error)], actions: [button(t('取消'), { onclick: () => close() }), apply] }
    },
  })
}

function advancedTab(ctx, profile, users, draft, changed, writable, openJson = false) {
  const graceError = h('div', { class: 'error', role: 'alert' })
  const graceInput = h('input', {
    type: 'number', min: '0', max: '365', step: '1',
    value: draft.spec.offline?.graceDays ?? '', placeholder: '7', disabled: !writable,
    oninput: (event) => {
      const current = draft.spec
      const raw = event.target.value.trim()
      if (raw === '') {
        delete current.offline
        setFieldError(graceInput, graceError, '')
        changed()
        return
      }
      const n = Number(raw)
      if (!Number.isInteger(n) || n < 0 || n > 365) {
        setFieldError(graceInput, graceError, t('请输入 0–365 之间的整数'))
        return
      }
      setFieldError(graceInput, graceError, '')
      current.offline = { graceDays: n }
      changed()
    },
  })
  const agentRuntimePanel = () => {
    const ar = draft.spec.agentRuntime ?? {}
    const pkgSetters = {}
    const pkgField = (platformKey, label) => {
      const existing = ar.packages?.[platformKey] ?? {}
      const shaError = h('div', { class: 'error', role: 'alert' })
      const urlError = h('div', { class: 'error', role: 'alert' })
      const shaInput = h('input', {
        class: 'mono',
        value: existing.sha256 ?? '',
        disabled: !writable,
        placeholder: t('64 位十六进制 SHA-256（留空则使用客户端内置包）'),
      })
      const urlInput = h('input', {
        class: 'mono',
        value: existing.url ?? '',
        disabled: !writable,
        placeholder: t('可选，例如 https://intranet.example.com/runtime.zip'),
      })
      const syncPackage = () => {
        const sha = shaInput.value.trim().toLowerCase()
        const url = urlInput.value.trim()
        setFieldError(shaInput, shaError, '')
        setFieldError(urlInput, urlError, '')
        if (sha === '' && url === '') {
          if (draft.spec.agentRuntime?.packages) {
            Reflect.deleteProperty(draft.spec.agentRuntime.packages, platformKey)
            if (Object.keys(draft.spec.agentRuntime.packages).length === 0) delete draft.spec.agentRuntime.packages
            if (Object.keys(draft.spec.agentRuntime).length === 0) delete draft.spec.agentRuntime
          }
          changed()
          return
        }
        if (!/^[0-9a-f]{64}$/.test(sha)) {
          setFieldError(shaInput, shaError, t('SHA-256 必须是 64 位十六进制字符'))
        }
        if (url !== '' && !/^https?:\/\/[^\s#]+$/i.test(url)) {
          setFieldError(urlInput, urlError, t('请填写以 http:// 或 https:// 开头的完整地址'))
        }
        draft.spec.agentRuntime ??= {}
        draft.spec.agentRuntime.packages ??= {}
        draft.spec.agentRuntime.packages[platformKey] = { sha256: sha, ...(url !== '' && { url }) }
        changed()
      }
      shaInput.addEventListener('input', syncPackage)
      urlInput.addEventListener('input', syncPackage)
      pkgSetters[platformKey] = (sha, url) => {
        shaInput.value = sha
        urlInput.value = url
        syncPackage()
      }
      return h('div', { class: 'subsection' },
        h('div', { class: 'section-title' }, label),
        h('div', { class: 'field-row' },
          field('SHA-256', shaInput, t('固定运行时包 zip 的校验哈希；固定哈希后即使没有官方发布签名也可导入企业自建包'), shaError),
          field(t('内网下载地址（可选）'), urlInput, t('客户端本地无匹配包时从该地址下载，支持 HTTP/HTTPS'), urlError),
        ),
      )
    }

    const hostedHost = h('div', { class: 'stack' }, h('div', { class: 'caption' }, t('正在加载服务端托管包…')))
    const formatMb = (bytes) => (Number(bytes) / (1024 * 1024)).toFixed(1) + ' MB'
    let hostedMaxBytes = null
    const refreshHosted = async () => {
      try {
        const res = await api('GET', '/admin/api/runtime-packs')
        if (typeof res?.maxBytes === 'number' && res.maxBytes > 0) hostedMaxBytes = res.maxBytes
        const list = res?.packages ?? []
        if (list.length === 0) {
          hostedHost.replaceChildren(h('div', { class: 'caption' }, t('暂无已上传的运行时包；可直接上传官方或企业构建的运行时 zip，一键填入上方下载地址')))
          return
        }
        hostedHost.replaceChildren(table([
          { label: t('平台与版本'), cell: p => h('div', {},
            h('div', { class: 'cell-title' }, `${p.platform} · ${p.runtimeVersion}`),
            h('div', { class: 'cell-sub' }, `Python ${p.pythonVersion} · ${formatMb(p.sizeBytes)}`)) },
          { label: t('来源与校验'), cell: p => h('div', {},
            badge(p.signed ? t('官方签名') : t('企业自建（需固定哈希）'), p.signed ? 'ok' : 'plain'),
            !p.filePresent && ' ',
            !p.filePresent && badge(t('文件缺失'), 'bad'),
            h('div', { class: 'cell-sub mono', title: p.sha256 }, p.sha256.slice(0, 12) + '…')) },
          { label: '', className: 'right', cell: p => {
            const fillBtn = writable ? button(t('填入当前策略'), {
              kind: 'small',
              disabled: !p.filePresent,
              onclick: () => {
                pkgSetters[p.platform]?.(p.sha256, p.downloadUrl)
                toast(t('已填入策略草稿，保存后下发给设备'))
              },
            }) : null
            const delBtn = writable ? button(t('删除'), {
              kind: 'small',
              onclick: () => busy(delBtn, async () => {
                try {
                  await api('DELETE', '/admin/api/runtime-packs/' + p.sha256)
                  toast(t('已删除托管运行时包'))
                  await refreshHosted()
                } catch (err) {
                  if (err.code === 'runtime_pack_in_use') {
                    const names = (err.profiles ?? []).map(pr => pr.name).join('、')
                    if (await confirmAction({
                      title: t('确认强制删除正在使用的运行时包？'),
                      text: tf('以下场景包仍引用该哈希：{profiles}。删除后客户端将无法从本服务端下载它。', { profiles: names }),
                      confirmLabel: t('强制删除'),
                    })) {
                      try {
                        await api('DELETE', '/admin/api/runtime-packs/' + p.sha256 + '?force=1')
                        toast(t('已强制删除托管运行时包'))
                        await refreshHosted()
                      } catch (forceErr) {
                        toast(forceErr.message, 'bad')
                      }
                    }
                  } else {
                    toast(err.message, 'bad')
                  }
                }
              }),
            }) : null
            return h('div', { class: 'row-actions' }, fillBtn, delBtn)
          } },
        ], list))
      } catch (err) {
        hostedHost.replaceChildren(h('div', { class: 'caption' }, err.message))
      }
    }
    void refreshHosted()

    const fileInput = h('input', { type: 'file', accept: '.zip', hidden: true })
    const uploadBtn = writable ? button(t('上传运行时包 (.zip)'), {
      kind: 'secondary',
      onclick: () => fileInput.click(),
    }) : null
    if (writable) {
      fileInput.addEventListener('change', async () => {
        const file = fileInput.files?.[0]
        fileInput.value = ''
        if (!file) return
        if (hostedMaxBytes !== null && file.size > hostedMaxBytes) {
          toast(tf('文件体积 ({size}) 超过服务端允许上限 ({max})', {
            size: formatMb(file.size),
            max: formatMb(hostedMaxBytes),
          }), 'bad')
          return
        }
        await busy(uploadBtn, async () => {
          try {
            const uploaded = await apiBinary(
              'POST',
              '/admin/api/runtime-packs?filename=' + encodeURIComponent(file.name),
              file,
              'application/zip',
            )
            toast(tf('已上传 {plat} {ver}', { plat: uploaded.platform, ver: uploaded.runtimeVersion }))
            await refreshHosted()
          } catch (err) {
            toast(err.message, 'bad')
          }
        })
      })
    }

    return panel({
      title: t('Agent 运行环境'),
      description: t('控制员工电脑上 Agent 执行 Python 脚本及办公库时的运行时来源；企业模式默认与个人版一致，优先使用本机 Python 3.10+，缺少时自动使用内置运行时'),
      body: [
        field(
          t('Python 运行时策略'),
          select(
            [
              ['', t('跟随默认（自动：本机优先，缺少时使用内置运行时）')],
              ['local-first', t('自动（优先使用本机 Python 3.10+，缺少时自动使用内置运行时）')],
              ['bundled', t('强制使用内置运行时（环境一致，不回退本机 Python）')],
            ],
            ar.python ?? '',
            (value) => {
              if (value === '') {
                if (draft.spec.agentRuntime) {
                  delete draft.spec.agentRuntime.python
                  if (Object.keys(draft.spec.agentRuntime).length === 0) delete draft.spec.agentRuntime
                }
              } else {
                draft.spec.agentRuntime ??= {}
                draft.spec.agentRuntime.python = value
              }
              changed()
            },
            t('Python 运行时策略'),
          ),
          t('若场景包同时禁用了 bash / pwsh 等命令行工具，Python 脚本将无法执行'),
        ),
        pkgField('win-x64', 'Windows x64'),
        pkgField('mac-arm64', 'macOS Apple Silicon (arm64)'),
        h('div', { class: 'subsection' },
          h('div', { class: 'toolbar' },
            h('div', { class: 'section-title' }, t('服务端托管运行时包')),
            h('span', { class: 'spacer' }),
            uploadBtn,
            fileInput,
          ),
          hostedHost,
        ),
      ],
    })
  }
  const autoCheckSelect = select([['', t('跟随组织 / 客户端默认')], ['on', t('开启')], ['off', t('关闭')]], draft.spec.updates?.autoCheck === undefined ? '' : draft.spec.updates.autoCheck ? 'on' : 'off', (value) => {
    const current = draft.spec
    current.updates ??= {}
    if (value === '') delete current.updates.autoCheck; else current.updates.autoCheck = value === 'on'
    if (Object.keys(current.updates).length === 0) delete current.updates
    changed()
  }, t('自动检查更新'))
  autoCheckSelect.disabled = !writable
  const forceSelect = select([['', t('跟随组织默认')], ['on', t('开启')], ['off', t('关闭')]], draft.spec.updates?.force === undefined ? '' : draft.spec.updates.force ? 'on' : 'off', (value) => {
    const current = draft.spec
    current.updates ??= {}
    if (value === '') delete current.updates.force; else current.updates.force = value === 'on'
    if (Object.keys(current.updates).length === 0) delete current.updates
    changed()
  }, t('强制升级'))
  forceSelect.disabled = !writable
  return h('div', {},
    panel({
      title: t('客户端更新与离线策略'),
      description: t('留空时继承「设备与接入 → 客户端更新」中的组织全局升级策略；仅在需要为特定部门覆盖更新源或灰度强制升级时填写'),
      actions: [h('a', { class: 'btn small ghost', href: '#/updates' }, t('前往组织更新设置'))],
      body: [
        h('div', { class: 'field-row' },
          field(t('客户端更新源'), h('input', { value: draft.spec.updates?.feedUrl ?? '', disabled: !writable, placeholder: t('留空则继承组织设置'), oninput: (event) => {
            const current = draft.spec
            current.updates ??= {}
            if (event.target.value === '') delete current.updates.feedUrl; else current.updates.feedUrl = event.target.value
            if (Object.keys(current.updates).length === 0) delete current.updates
            changed()
          } }), t('内网更新镜像的 latest.json 地址')),
          field(t('自动检查更新'), autoCheckSelect, t('关闭后客户端不再自动提示更新，由 IT 统一升级')),
          field(t('离线宽限（天）'), graceInput, t('无法连接服务端时，允许继续使用本地缓存配置的天数'), graceError)),
        h('div', { class: 'field-row' },
          field(t('强制升级'), forceSelect, t('开启后，低于目标版本的客户端必须升级后才能继续使用')),
          field(t('最低要求版本（可选）'), h('input', { value: draft.spec.updates?.minVersion ?? '', disabled: !writable, placeholder: t('例如：0.11.0（留空跟随组织或更新源）'), oninput: (event) => {
            const current = draft.spec
            current.updates ??= {}
            const cleaned = event.target.value.trim().replace(/^v/i, '')
            if (cleaned === '') delete current.updates.minVersion; else current.updates.minVersion = cleaned
            if (Object.keys(current.updates).length === 0) delete current.updates
            changed()
          } }), t('配合强制升级使用，仅对低于该版本的设备强制要求更新'))),
      ],
    }),
    agentRuntimePanel(),
    historyTab(ctx, profile, users),
    panel({
      title: 'JSON',
      body: h('details', { class: 'details-box', open: openJson ? true : null },
        h('summary', {}, t('展开编辑原始 JSON')),
        jsonTab(draft, changed, writable)),
    }),
  )
}

/** The install target the client runs for an approved market version. */
export function installSpec(plugin) {
  const source = plugin.version.source
  if (source.type === 'npm' || source.type === 'hosted') return plugin.name + '@' + plugin.version.version
  const repository = source.url.replace(/\/+$/, '').replace(/\.git$/i, '')
  return 'git+' + repository + '.git#' + source.commit + (source.path ? '&path:/' + source.path : '')
}

/** Same members, order aside — for the dirty check on checkbox pickers. */
function sameMembers(a, b) {
  return a.size === b.size && [...a].every(value => b.has(value))
}

async function pickFromMarket(spec, redraw) {
  const market = await api('GET', '/admin/api/market')
  const approved = market.plugins.filter(plugin => plugin.status === 'approved' && plugin.version)
  const chosen = new Set((spec.plugins?.required ?? []).map(plugin => plugin.name))
  const initial = new Set(chosen)
  const picked = await openDialog({
    title: t('从插件市场选择必装插件'),
    wide: true,
    isDirty: () => !sameMembers(chosen, initial),
    build: (close) => ({
      body: approved.length === 0
        ? empty({ iconName: 'store', title: t('插件市场暂无上架插件'), text: t('请先在插件市场审核并上架插件'), action: h('a', { class: 'btn', href: '#/market', onclick: () => close() }, t('前往插件市场')) })
        : [
          h('p', { class: 'muted' }, t('勾选的插件将按市场审核版本自动安装到对应成员的电脑上')),
          h('div', { class: 'checks' }, approved.map(plugin => h('label', { class: 'check' + (chosen.has(plugin.name) ? ' on' : '') },
            h('input', { type: 'checkbox', checked: chosen.has(plugin.name), onchange: (event) => {
              if (event.target.checked) chosen.add(plugin.name); else chosen.delete(plugin.name)
              event.target.closest('.check').classList.toggle('on', event.target.checked)
            } }),
            h('div', {}, h('div', { class: 'check-title' }, loc(plugin.title) || plugin.name), h('div', { class: 'check-desc mono' }, plugin.name + ' ' + plugin.version.version))))),
        ],
      actions: approved.length === 0 ? [] : [button(t('取消'), { onclick: () => close() }), button(t('设为必装'), { kind: 'primary', onclick: () => close(true) })],
    }),
  })
  if (!picked) return
  const fromMarket = new Set(approved.map(plugin => plugin.name))
  // Required plugins that are not in the market stay as they are.
  const kept = (spec.plugins?.required ?? []).filter(plugin => !fromMarket.has(plugin.name) || chosen.has(plugin.name))
  const byName = new Map(kept.map(plugin => [plugin.name, plugin]))
  for (const plugin of approved) if (chosen.has(plugin.name)) byName.set(plugin.name, { name: plugin.name, spec: installSpec(plugin) })
  spec.plugins ??= {}
  spec.plugins.required = [...byName.values()]
  if (spec.plugins.required.length === 0) delete spec.plugins.required
  if (Object.keys(spec.plugins).length === 0) delete spec.plugins
  redraw()
}

function catalogProviderNames(catalog) {
  return new Map(catalog.upstreams.map(upstream => [upstream.id, upstream.builtin ? t('默认服务商') : upstream.name]))
}

/** Same display names from different upstreams must be distinguishable in the Agent's picker. */
function profileCatalogModel(catalog, model) {
  if (!catalog.models.some(other => other.name === model.name && other.upstreamId !== model.upstreamId)) return model
  const name = catalogProviderNames(catalog).get(model.upstreamId) ?? model.upstreamId
  return { ...model, name: model.name + ' / ' + name }
}

/** Build a DesiredState/ProfileSpec ModelEntry aligned with DSH pi-ai fields from a catalog model. */
function modelEntryFromCatalog(catalog, item) {
  const model = profileCatalogModel(catalog, item)
  const entry = {
    id: model.id,
    ...model.name && { name: model.name },
    ...model.contextWindow && { contextWindow: model.contextWindow },
    ...model.maxTokens && { maxTokens: model.maxTokens },
  }
  if (Array.isArray(model.input) && model.input.length > 0) entry.input = [...model.input]
  if (model.reasoningEfforts === false) entry.reasoningEfforts = false
  else if (model.reasoningEfforts && typeof model.reasoningEfforts === 'object') entry.reasoningEfforts = { ...model.reasoningEfforts }
  return entry
}

function catalogModelChoices(catalog, selectable, chosen) {
  const upstreamNames = catalogProviderNames(catalog)
  const byUpstream = new Map()
  for (const model of selectable) {
    if (!byUpstream.has(model.upstreamId)) byUpstream.set(model.upstreamId, [])
    byUpstream.get(model.upstreamId).push(model)
  }
  const groups = [...byUpstream].map(([id, models]) => [upstreamNames.get(id) ?? id, models])
  return groups.map(([name, models]) => h('fieldset', { class: 'provider-model-group' },
    h('legend', { class: 'section-title' }, name),
    h('div', { class: 'checks' }, models.map(model => {
      return h('label', { class: 'check' + (chosen.has(model.id) ? ' on' : '') },
        h('input', { type: 'checkbox', checked: chosen.has(model.id), onchange: (event) => {
          if (event.target.checked) chosen.add(model.id); else chosen.delete(model.id)
          event.target.closest('.check').classList.toggle('on', event.target.checked)
        } }),
        h('div', {}, h('div', { class: 'check-title' }, model.name ?? model.id, model.recommended ? ' / ' + t('推荐') : ''),
          h('div', { class: 'check-desc mono' }, model.upstreamModel ?? model.id)))
    }))))
}

function isCatalogRoute(ctx, route, credential) {
  return ctx.me.gatewayUrl !== undefined
    && route.credential === credential && route.baseURL.replace(/\/+$/, '') === ctx.me.gatewayUrl.replace(/\/+$/, '')
}

function replaceRouteModels(spec, key, models) {
  if (models.length > 0) spec.models.providers[key].models = models
  else spec.models.providers = Object.fromEntries(Object.entries(spec.models.providers).filter(([name]) => name !== key))
  if (spec.models.default?.provider === key && !models.some(model => model.id === spec.models.default.model)) delete spec.models.default
  if (Object.keys(spec.models.providers).length === 0) delete spec.models
}

/** Build a shared company gateway provider route from enabled catalog models, reusing an existing route key if present. */
export function companyModelRoute(ctx, catalog, profiles = []) {
  if (ctx.me.gateway !== 'direct' || !ctx.me.gatewayUrl) return undefined
  const gatewayCredential = ctx.me.gatewayCredential ?? 'DSH_ORG_GATEWAY_KEY'
  const upstreamNames = catalogProviderNames(catalog)
  const available = (catalog.models ?? []).filter(model => model.enabled && upstreamNames.has(model.upstreamId))
  if (available.length === 0) return undefined
  let key
  for (const profile of profiles) {
    const hit = Object.entries(profile.spec?.models?.providers ?? {}).find(([, route]) => isCatalogRoute(ctx, route, gatewayCredential))
    if (hit) { key = hit[0]; break }
  }
  key ??= 'org-gateway-' + Array.from(crypto.getRandomValues(new Uint8Array(12)), byte => byte.toString(16).padStart(2, '0')).join('')
  const models = available.map(item => modelEntryFromCatalog(catalog, item))
  return {
    key,
    route: { displayName: t('公司模型'), api: 'openai-completions', baseURL: ctx.me.gatewayUrl, credential: gatewayCredential, models },
  }
}

async function pickFromCatalog(ctx, spec, gatewayCredential, catalog, redraw) {
  const upstreamNames = catalogProviderNames(catalog)
  const available = catalog.models.filter(model => model.enabled && upstreamNames.has(model.upstreamId))
  const routes = Object.entries(spec.models?.providers ?? {})
  const existing = routes.find(([, route]) => isCatalogRoute(ctx, route, gatewayCredential))
  const selectedElsewhere = new Set(routes.filter(([key, route]) => key !== existing?.[0] && isCatalogRoute(ctx, route, gatewayCredential))
    .flatMap(([, route]) => route.models.map(model => model.id)))
  const selectable = available.filter(model => !selectedElsewhere.has(model.id))
  const selectableIds = new Set(selectable.map(model => model.id))
  const oldModels = existing?.[1].models ?? []
  const chosen = new Set(oldModels.filter(model => selectableIds.has(model.id)).map(model => model.id))
  const initial = new Set(chosen)
  const choices = catalogModelChoices(catalog, selectable, chosen)
  const picked = await openDialog({
    title: t('按服务商选择模型'),
    wide: true,
    isDirty: () => !sameMembers(chosen, initial),
    build: (close) => ({
      body: choices.length === 0
        ? empty({ iconName: 'cpu', title: t('暂无可选模型'), text: t('请先在「模型库」中添加并启用模型'), action: h('a', { class: 'btn', href: '#/models', onclick: () => close() }, t('前往模型库')) })
        : [h('p', { class: 'muted' }, t('勾选的模型将显示在员工的模型列表中，并按模型库单价统计费用')), choices],
      actions: choices.length === 0 ? [] : [button(t('取消'), { onclick: () => close() }), button(t('使用这些模型'), { kind: 'primary', onclick: () => close(true) })],
    }),
  })
  if (!picked || sameMembers(chosen, initial)) return

  const selectableById = new Map(selectable.map(item => [item.id, item]))
  const models = oldModels
    .filter(model => !selectableIds.has(model.id) || chosen.has(model.id))
    .map(model => (selectableById.has(model.id) ? modelEntryFromCatalog(catalog, selectableById.get(model.id)) : model))
  for (const item of selectable) {
    if (!chosen.has(item.id) || initial.has(item.id)) continue
    models.push(modelEntryFromCatalog(catalog, item))
  }
  if (existing) replaceRouteModels(spec, existing[0], models)
  else {
    const key = 'org-gateway-' + Array.from(crypto.getRandomValues(new Uint8Array(12)), byte => byte.toString(16).padStart(2, '0')).join('')
    spec.models ??= { providers: {} }
    spec.models.providers[key] = { displayName: t('公司模型'), api: 'openai-completions', baseURL: ctx.me.gatewayUrl, credential: gatewayCredential, models }
  }
  redraw()
}

// ---------- assign tab ----------

function assignTab(ctx, profile, mine, departments, users, devices, reach) {
  const writable = ctx.canWrite() && !profile.archived_at
  const activeUsers = users.filter(user => user.status === 'active')
  const scoped = devices.filter(device => device.status === 'active' && reach.has(device.user_id))
  const renderTarget = (binding) => {
    const label = targetLabel(binding, departments, users)
    if (binding.target_type === 'department') return h('a', { href: '#/members?department=' + encodeURIComponent(binding.target_id) }, label)
    if (binding.target_type === 'user') return h('a', { href: '#/members/' + encodeURIComponent(binding.target_id) }, label)
    return label
  }
  return h('div', {},
    activeUsers.length === 0 && callout('info', h('span', {}, t('当前尚无在职成员，需先'), ' ', h('a', { href: '#/members' }, t('添加成员或接入企业通讯录')), t('后配置才会下发'))),
    panel({
      title: t('分配范围'),
      description: t('下级部门将自动继承上级部门的场景包'),
      actions: writable ? [button(mine.length > 0 ? t('编辑分配') : t('添加分配'), { kind: 'primary small', iconName: 'plus', onclick: () => assignDialog(ctx, profile, departments, users, mine) })] : [],
      flush: true,
      body: table([
        { label: t('对象'), cell: binding => h('div', { class: 'title-line' }, icon(binding.target_type === 'tenant' ? 'overview' : binding.target_type === 'department' ? 'tree' : 'user'), renderTarget(binding)) },
        { label: t('类型'), cell: binding => ({ tenant: t('全员'), department: t('部门'), user: t('个人') })[binding.target_type] },
        { label: '', className: 'right', cell: binding => writable && button(t('移除'), { kind: 'small ghost', onclick: async (event) => {
          const btn = event.currentTarget
          const target = targetLabel(binding, departments, users)
          if (!await confirmAction({
            title: tf('移除「{target}」的分配？', { target }),
            text: tf('移除后，「{target}」将不再收到场景包「{profile}」，在线设备将自动移除对应配置', { target, profile: profile.name }),
            confirmLabel: t('移除'),
          })) return
          await busy(btn, async () => {
            await api('DELETE', '/admin/api/bindings/' + binding.id)
            toast(t('已取消分配'))
            ctx.refresh()
          })
        } }) },
      ], mine, { emptyState: empty({ iconName: 'layers', title: t('暂未分配'), text: t('分配给全员、部门或个人后生效') }) }),
    }),
    panel({
      title: t('生效情况'),
      description: tf('已覆盖 {n} 位在职成员名下的设备', { n: reach.size }),
      actions: reach.size > 0 && scoped.length === 0 ? [h('a', { class: 'btn small ghost', href: '#/distribution' }, t('邀请员工接入'))] : [],
      flush: true,
      body: rolloutPanel(scoped, ctx.me.organization.revision, { compact: true }),
    }),
  )
}

function assignDialog(ctx, profile, departments, users, existingBindings = []) {
  const activeUsers = users.filter(user => user.status === 'active')
  const userById = new Map(users.map(user => [user.id, user]))
  const deptById = new Map(departments.map(dep => [dep.id, dep]))

  const initialItems = existingBindings.map(binding => ({
    type: binding.target_type,
    id: binding.target_type === 'tenant' ? '' : binding.target_id,
  }))
  const initialKeys = new Set(initialItems.map(targetKey))

  const extraSelected = []
  for (const binding of existingBindings) {
    if (binding.target_type === 'department' && !deptById.has(binding.target_id)) {
      extraSelected.push({ type: 'department', id: binding.target_id, label: t('已删除的部门'), sublabel: binding.target_id, badge: t('已删除') })
    } else if (binding.target_type === 'user') {
      const user = userById.get(binding.target_id)
      if (!user) {
        extraSelected.push({ type: 'user', id: binding.target_id, label: t('已删除的成员'), sublabel: binding.target_id, badge: t('已删除') })
      } else if (user.status !== 'active') {
        extraSelected.push({ type: 'user', id: user.id, label: user.name, sublabel: user.email ?? t('成员'), badge: t('已停用') })
      }
    }
  }

  let selectedItems = [...initialItems]
  const dirty = () => !sameMembers(new Set(selectedItems.map(targetKey)), initialKeys)

  return openDialog({
    title: tf('分配「{name}」', { name: profile.name }),
    wide: true,
    isDirty: dirty,
    build: (close) => {
      const save = button(existingBindings.length === 0 ? t('分配') : t('保存分配'), {
        kind: 'primary',
        disabled: true,
        onclick: () => busy(save, async () => {
          await api('PUT', '/admin/api/bindings', {
            profileId: profile.id, targets: selectedItems.map(({ type, id }) => ({ type, id })), baseIds: existingBindings.map(binding => binding.id),
          })
          toast(existingBindings.length === 0 ? t('已分配，在线设备将自动同步') : t('已更新分配，在线设备将自动同步'))
          close(true)
          ctx.refresh()
        }),
      })
      const updateSave = () => {
        save.disabled = !dirty() || (existingBindings.length === 0 && selectedItems.length === 0)
      }
      const picker = orgTreePicker({
        orgName: orgDisplayName(ctx.me.organization.name),
        departments,
        users: activeUsers,
        mode: 'multi',
        allowTenant: true,
        allowDepartment: true,
        allowUser: true,
        showSelectedPane: true,
        showInheritance: true,
        selected: selectedItems,
        extraSelected,
        onChange: (items) => {
          selectedItems = items
          updateSave()
        },
      })
      updateSave()
      return {
        body: [
          h('p', { class: 'muted' }, t('选择此场景包的生效对象；下级部门将自动继承上级部门的分配')),
          picker.element,
        ],
        actions: [
          button(t('取消'), { onclick: () => close() }),
          save,
        ],
      }
    },
  })
}

// ---------- history tab ----------

function historyTab(ctx, profile, users) {
  const writable = ctx.canWrite() && !profile.archived_at
  const names = new Map(users.map(user => [user.id, user.name]))
  const versions = profile.versions
  return panel({
    title: t('版本历史'),
    description: t('每次保存都会生成新版本；回滚会基于所选历史版本创建新版本'),
    flush: true,
    body: table([
      { label: t('版本'), cell: version => h('div', { class: 'title-line' }, h('span', { class: 'num cell-title' }, 'v' + version.version), version.version === profile.current_version && badge(t('当前'), 'ok')) },
      { label: t('说明'), className: 'wrap', cell: version => formatVersionNote(version.note) || h('span', { class: 'faint' }, '—') },
      { label: t('保存人'), cell: version => (version.created_by === 'bootstrap' ? t('初始管理员') : names.get(version.created_by) ?? version.created_by ?? '—') },
      { label: t('时间'), cell: version => timeCell(version.created_at) },
      { label: '', className: 'right', cell: version => h('div', { class: 'row-actions' },
        button(t('对比'), { kind: 'small', onclick: () => compareDialog(versions, version) }),
        writable && version.version !== profile.current_version && button(t('回滚到此版本'), { kind: 'small', onclick: async (event) => {
          const btn = event.currentTarget
          const nextVersion = profile.current_version + 1
          if (!await confirmAction({
            title: tf('回滚至 v{n}？', { n: version.version }),
            text: tf('将基于 v{from} 的内容保存为新版本 v{to}，在线设备将自动同步', { from: version.version, to: nextVersion }),
            confirmLabel: t('回滚'),
          })) return
          await busy(btn, async () => {
            await api('POST', '/admin/api/profiles/' + profile.id + '/rollback', { version: version.version })
            toast(tf('已回滚至 v{from}（生成 v{to}）', { from: version.version, to: nextVersion }))
            ctx.refresh()
          })
        } })) },
    ], versions),
  })
}

function compareDialog(versions, version) {
  const index = versions.indexOf(version)
  const previous = versions[index + 1]
  return openDialog({
    title: previous ? tf('v{from} 到 v{to} 的变化', { from: previous.version, to: version.version }) : tf('v{n}（第一个版本）', { n: version.version }),
    wide: true,
    build: (close) => ({
      body: lineDiff(stableJson(previous?.spec ?? {}), stableJson(version.spec)),
      actions: [button(t('关闭'), { onclick: () => close() })],
    }),
  })
}

// ---------- json tab ----------

function jsonTab(draft, changed, writable) {
  const editor = h('textarea', { class: 'code', spellcheck: 'false', disabled: !writable, 'aria-label': t('场景包 JSON') })
  editor.value = JSON.stringify(draft.spec, null, 2)
  const status = h('div', { class: 'help' }, t('模型与工具权限请在对应页签中编辑；此处可用于调整其余高级字段'))
  editor.addEventListener('input', () => {
    try {
      const next = JSON.parse(editor.value)
      if (next === null || typeof next !== 'object' || Array.isArray(next)) throw new Error(t('JSON 顶层必须是对象'))
      if (stableJson(next.models) !== stableJson(draft.spec.models) || stableJson(next.tools) !== stableJson(draft.spec.tools)) {
        status.className = 'error'
        status.textContent = t('请在「模型」或「工具权限」页签中修改对应配置')
        return
      }
      draft.spec = next
      status.className = 'help'
      status.textContent = t('JSON 格式有效')
      changed()
    } catch (error) {
      status.className = 'error'
      status.textContent = tf('JSON 格式错误：{message}', { message: error.message })
    }
  })
  return h('div', { class: 'field' }, editor, status)
}

