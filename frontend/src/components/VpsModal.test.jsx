import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'
import { VpsModal } from './VpsModal.jsx'
import { PrefsProvider, LOCALE_STORAGE_KEY } from '../i18n.jsx'

const controller = () => ({ open: true, close: vi.fn(), jobs: [], request: vi.fn(), error: '' })

it('requires inspection, blocks unknown services and clears credentials after closing', async () => {
  const vps = controller()
  vps.request.mockResolvedValueOnce({ action: 'blocked', error: 'third_party_deployment_protected' }).mockResolvedValueOnce({ action: 'install' }).mockResolvedValueOnce({ id: 'task' })
  const { rerender } = render(<VpsModal vps={vps} />)
  const user = userEvent.setup()
  await user.type(screen.getByLabelText('VPS 管理地址'), '203.0.113.10')
  await user.type(screen.getByLabelText('root 密码'), 'private-secret')
  expect(screen.getByRole('button', { name: '按检查结果执行' })).toBeDisabled()
  await user.click(screen.getByRole('button', { name: '检查环境' }))
  expect(await screen.findByText(/third_party_deployment_protected/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '按检查结果执行' })).toBeDisabled()
  await user.click(screen.getByRole('button', { name: '检查环境' }))
  await user.click(screen.getByRole('button', { name: '按检查结果执行' }))
  expect(vps.request.mock.calls[2][0]).toBe('deployments')
  await waitFor(() => expect(screen.getByLabelText('root 密码')).toHaveValue(''))
  await user.type(screen.getByLabelText('root 密码'), 'another-secret')
  rerender(<VpsModal vps={{ ...vps, open: false }} />)
  rerender(<VpsModal vps={vps} />)
  expect(screen.getByLabelText('root 密码')).toHaveValue('')
})

it('renders real progress and permits closing without cancelling deployment', async () => {
  const vps = controller()
  vps.jobs = [{ id: 'task', host: '203.0.113.10', active: true, stage: 'downloading', downloaded: 1024, total: 2048, source: 'proxy', events: ['checking', 'downloading'] }]
  render(<VpsModal vps={vps} />)
  expect(screen.getByRole('progressbar')).toHaveAttribute('value', '1024')
  expect(screen.getByRole('progressbar')).toHaveAttribute('max', '2048')
  expect(screen.queryByLabelText('root 密码')).not.toBeInTheDocument()
  fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' })
  expect(vps.close).toHaveBeenCalledOnce()
  expect(vps.request).not.toHaveBeenCalled()
})

it('names both missing components and submits the ordinary deployment action', async () => {
  const vps = controller()
  vps.request.mockResolvedValueOnce({ action: 'restore_components', missing: ['binary', 'service'] }).mockResolvedValueOnce({ id: 'task' })
  render(<VpsModal vps={vps} />)
  fireEvent.change(screen.getByLabelText('VPS 管理地址'), { target: { value: '203.0.113.10' } })
  fireEvent.change(screen.getByLabelText('SSH 认证'), { target: { value: 'local_key' } })
  fireEvent.click(screen.getByRole('button', { name: '检查环境' }))
  expect(await screen.findByText(/自动补齐Hysteria2 程序和服务启动文件/)).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: '按检查结果执行' }))
  await waitFor(() => expect(vps.request).toHaveBeenCalledWith('deployments', expect.objectContaining({ id: '', auth: 'local_key' }), expect.any(AbortSignal)))
})

it('shows the recovery progress on the original task and a concrete blocker on rollback', () => {
  const vps = controller()
  const job = { id: 'old', host: '203.0.113.10', active: true, stage: 'restoring_service', events: ['rechecking_service', 'restoring_binary'] }
  const { rerender } = render(<VpsModal vps={{ ...vps, jobs: [job] }} />)
  expect(screen.getByText('恢复服务启动文件')).toBeInTheDocument()
  expect(screen.getByText('重新检查已有服务并自动修复')).toBeInTheDocument()
  rerender(<VpsModal vps={{ ...vps, jobs: [{ ...job, active: false, stage: 'rolled_back', events: ['Remote error: udp_port_in_use'] }] }} />)
  expect(screen.getByRole('alert')).toHaveTextContent('UDP 端口正由其他进程占用')
})

it('resumes a failed host-key job with one click on its original endpoint', async () => {
  const vps = controller()
  const job = { id: 'a'.repeat(48), host: '203.0.113.10', auth_method: 'local_key', ssh_port: 2222, listen_port: 543, node_host: 'edge.example.org', node_port: 30543, active: false, stage: 'error', events: ['Remote error: service_unhealthy'] }
  vps.jobs = [job]
  vps.request.mockResolvedValue({ id: job.id })
  render(<VpsModal vps={vps} />)
  fireEvent.click(screen.getByRole('button', { name: '使用主机密钥继续恢复' }))
  await waitFor(() => expect(vps.request).toHaveBeenCalledWith('deployments', expect.objectContaining({ id: job.id, auth: 'local_key', secret: '', host: job.host, ssh_port: 2222, node_host: job.node_host, node_port: 30543 }), expect.any(AbortSignal)))
})

it('resumes the original NAT endpoint instead of creating a new installation', async () => {
  const vps = controller()
  vps.jobs = [{ id: 'a'.repeat(48), host: '203.0.113.10', ssh_port: 22022, listen_port: 543, node_host: 'node.example.com', node_port: 30543, active: false, stage: 'unknown', events: [] }]
  vps.request.mockResolvedValue({ id: vps.jobs[0].id })
  render(<VpsModal vps={vps} />)
  const user = userEvent.setup()
  await user.click(screen.getByRole('button', { name: '重新认证并核查' }))
  expect(screen.getByLabelText('SSH 端口')).toHaveValue(22022)
  expect(screen.getByLabelText('节点连接端口（0 为同监听端口）')).toHaveValue(30543)
  await user.type(screen.getByLabelText('root 密码'), 'secret')
  await user.click(screen.getByRole('button', { name: '核查远端任务' }))
  expect(vps.request).toHaveBeenCalledWith('deployments', expect.objectContaining({ id: 'a'.repeat(48), ssh_port: 22022, node_host: 'node.example.com', node_port: 30543 }), expect.any(AbortSignal))
})

it('shows English connection results and security requirements', () => {
  localStorage.setItem(LOCALE_STORAGE_KEY, 'en')
  const vps = controller()
  vps.jobs = [{ id: 'task', host: '203.0.113.10', stage: 'connectivity_failed', active: false, events: [] }]
  render(<PrefsProvider><VpsModal vps={vps} /></PrefsProvider>)
  expect(screen.getByText('Node saved; connectivity check failed')).toBeInTheDocument()
  expect(screen.queryByLabelText('Deployment access token')).not.toBeInTheDocument()
})

for (const auth of ['password', 'private_key', 'local_key']) {
  it(`allows inspection using ${auth} over remote HTTP with authorized access`, async () => {
    const vps = controller()
    vps.request.mockResolvedValue({ action: 'recover' })
    render(<VpsModal vps={vps} />)
    fireEvent.change(screen.getByLabelText('VPS 管理地址'), { target: { value: '203.0.113.10' } })
    fireEvent.change(screen.getByLabelText('SSH 认证'), { target: { value: auth } })
    if (auth !== 'local_key') fireEvent.change(screen.getByLabelText(auth === 'password' ? 'root 密码' : 'SSH 私钥'), { target: { value: 'secret' } })
    fireEvent.click(screen.getByRole('button', { name: '检查环境' }))
    await waitFor(() => expect(vps.request).toHaveBeenCalledWith('preflight', expect.objectContaining({ auth }), expect.any(AbortSignal)))
    expect(screen.getByRole('button', { name: 'HTTP 连接说明' })).toBeInTheDocument()
    expect(screen.queryByLabelText('部署访问令牌')).not.toBeInTheDocument()
  })
}

it('keeps deployment details hidden until requested and does not ask for a separate token', () => {
  const vps = controller()
  render(<VpsModal vps={vps} />)
  expect(screen.queryByText(/部署访问令牌/)).not.toBeInTheDocument()
  const help = screen.getByRole('button', { name: '部署说明' })
  fireEvent.mouseEnter(help)
  expect(screen.getByRole('tooltip')).toHaveTextContent('未知服务不会被覆盖')
  fireEvent.keyDown(help, { key: 'Escape' })
  expect(screen.queryByRole('tooltip')).not.toBeInTheDocument()
  expect(vps.close).not.toHaveBeenCalled()
  fireEvent.focus(help)
  expect(help).toHaveAttribute('aria-describedby', screen.getByRole('tooltip').id)
})

for (const [stage, label] of [
  ['inspecting', '检查 SSH 和远程环境'],
  ['waiting_for_deployment', '其他 Miao 正在部署，最多等待 120 秒后重新检查'],
  ['recovering_existing', '复用已有节点，保留密码和证书，不重启服务'],
  ['proxy_starting', '启用全局代理并选择节点'],
  ['proxy_ready', '全局代理已启用，连接验证通过'],
  ['proxy_failed', '节点已保存，代理启用失败'],
  ['activation_cancelled', '自动启用已取消，节点保留'],
]) {
  it(`shows CLI deployment activation stage ${stage}`, () => {
    const vps = controller()
    vps.jobs = [{ id: 'cli-task', host: '203.0.113.10', active: stage === 'proxy_starting', stage, events: [] }]
    render(<VpsModal vps={vps} />)
    expect(screen.getByText(label)).toBeInTheDocument()
    expect(screen.queryByText(stage)).not.toBeInTheDocument()
  })
}

it('allows a busy deployment to wait remotely instead of treating it as a blocked service', async () => {
  const vps = controller()
  vps.request.mockResolvedValueOnce({ action: 'busy' }).mockResolvedValueOnce({ id: 'task' })
  render(<VpsModal vps={vps} />)
  fireEvent.change(screen.getByLabelText('VPS 管理地址'), { target: { value: '203.0.113.10' } })
  fireEvent.change(screen.getByLabelText('SSH 认证'), { target: { value: 'local_key' } })
  fireEvent.click(screen.getByRole('button', { name: '检查环境' }))
  expect(await screen.findByText(/其他 Miao 正在部署；执行后最多等待 120 秒/)).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: '按检查结果执行' }))
  await waitFor(() => expect(vps.request).toHaveBeenCalledWith('deployments', expect.any(Object), expect.any(AbortSignal)))
})
