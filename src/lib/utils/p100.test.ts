/**
 * Unit tests for P100.getChildDevices() - the child device list of a hub.
 *
 * Regression: getChildDevices() was routed through sendRequest(), which reduces the answer of
 * TPAP and legacy logins to a boolean. The callers expect the complete response envelope
 * ({ error_code, result }), so hubs showed up without their sensors and TRVs.
 */
import { expect } from 'chai';
import mocha from 'mocha';

import P100 from './p100.js';

const { describe, it } = mocha;
const log = { debug: (): void => undefined, info: (): void => undefined, warn: (): void => undefined, error: (): void => undefined };
const list = { error_code: 0, result: { child_device_list: [{ device_id: 'A' }], sum: 1, start_index: 0 } };

/** Device with a TPAP login and stubbed transports; sendRequest() answers `true` like the real one. */
function makeDevice(): { device: P100; sent: string[] } {
  const device = new P100(log, '192.0.2.10', 'user@example.com', 'secret', 5);
  const sent: string[] = [];
  (device as any).sendRequest = async () => true;
  (device as any).tpapCipher = { isReady: true };
  (device as any).handleTpapRequest = async (payload: string) => {
    sent.push(JSON.parse(payload).method);
    return list;
  };
  return { device, sent };
}

describe('P100.getChildDevices', () => {
  it('returns the complete response envelope instead of the boolean of sendRequest()', async () => {
    const { device, sent } = makeDevice();
    expect(await device.getChildDevices()).to.deep.equal(list);
    expect(sent).to.deep.equal(['get_child_device_list']);
  });

  it('falls back to getChildDeviceList when get_child_device_list reports an error code', async () => {
    const { device, sent } = makeDevice();
    const legacy = { error_code: 0, result: { child_device_list: [{ device_id: 'B' }], sum: 1 } };
    (device as any).handleTpapRequest = async (payload: string) => {
      const method = JSON.parse(payload).method;
      sent.push(method);
      return method === 'get_child_device_list' ? { error_code: -1002, msg: 'ERR_UNKNOWN_METHOD' } : legacy;
    };
    expect(await device.getChildDevices()).to.deep.equal(legacy);
    expect(sent).to.deep.equal(['get_child_device_list', 'getChildDeviceList']);
  });

  it('falls back to getChildDeviceList when get_child_device_list throws', async () => {
    const { device } = makeDevice();
    let calls = 0;
    (device as any).handleTpapRequest = async () => {
      calls++;
      if (calls === 1) {
        throw new Error('boom');
      }
      return list;
    };
    expect(await device.getChildDevices()).to.deep.equal(list);
    expect(calls).to.equal(2);
  });

  it('uses the legacy transport when only tpLinkCipher is set', async () => {
    const device = new P100(log, '192.0.2.10', 'user@example.com', 'secret', 5);
    (device as any).tpLinkCipher = {};
    let sent = '';
    (device as any).handleRequest = async (payload: string) => {
      sent = JSON.parse(payload).method;
      return list;
    };
    expect(await device.getChildDevices()).to.deep.equal(list);
    expect(sent).to.equal('get_child_device_list');
  });

  it('resolves to an error envelope (and warns once) when both methods fail', async () => {
    const { device } = makeDevice();
    const warnings: string[] = [];
    (device as any).log = { ...log, warn: (m: string) => warnings.push(m) };
    let calls = 0;
    (device as any).handleTpapRequest = async () => {
      calls++;
      throw new Error('no route to hub');
    };
    const first = await device.getChildDevices();
    const second = await device.getChildDevices();
    expect(first).to.have.property('error_code', -1);
    expect(first).to.have.property('message', 'no route to hub');
    expect(second).to.have.property('error_code', -1);
    expect(calls).to.equal(4);
    expect(warnings).to.have.length(1);
  });
});
