"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);
var p100_exports = {};
__export(p100_exports, {
  default: () => P100
});
module.exports = __toCommonJS(p100_exports);
var import_tpLinkCipher = __toESM(require("./tpLinkCipher.js"));
var import_newTpLinkCipher = __toESM(require("./newTpLinkCipher.js"));
var import_tpapCipher = __toESM(require("./tpapCipher.js"));
var import_axios2 = __toESM(require("axios"));
var import_crypto = __toESM(require("crypto"));
var import_utf8 = __toESM(require("utf8"));
var import_http = __toESM(require("http"));
var import_https = __toESM(require("https"));
class P100 {
  constructor(log, ipAddress, email, password, timeout, port, useHttps) {
    this.log = log;
    this.ipAddress = ipAddress;
    this.email = email;
    this.password = password;
    this.timeout = timeout;
    this.log.debug("Constructing P100 on host: " + ipAddress);
    this.ip = ipAddress;
    if (port) this.port = port;
    if (useHttps) this.useHttps = useHttps;
    if (this.useHttps) {
      this._axios = import_axios2.default.create({
        httpsAgent: new import_https.default.Agent({ rejectUnauthorized: false })
      });
    }
    this.log.debug("P100 transport: " + (this.useHttps ? "https" : "http") + "://" + this.ip + ":" + this.port);
    this.encryptCredentials(email, password);
    this.createKeyPair();
    this.terminalUUID = import_crypto.default.randomUUID();
    this._reconnect_counter = 0;
    this._timeout = timeout;
  }
  log;
  ipAddress;
  email;
  password;
  timeout;
  _crypto = import_crypto.default;
  _axios = import_axios2.default;
  _utf8 = import_utf8.default;
  is_klap = true;
  is_tpap = false;
  klap_version = 0;
  // 0 = unknown, 1 = v1 (md5), 2 = v2 (sha256)
  deviceMac = "";
  encodedPassword;
  encodedEmail;
  privateKey;
  publicKey;
  ip;
  cookie;
  tplink_timeout;
  token;
  terminalUUID;
  _plugSysInfo;
  _reconnect_counter;
  _lastErrorMessage = "";
  _timeout;
  // Serializes requests per device. KLAP/TPAP derive the AES IV from a sequence
  // counter that encrypt() increments; overlapping requests (e.g. rapid commands
  // or a poll racing a command) would decrypt a response with the wrong seq and
  // yield garbage ("Expected double-quoted property name in JSON ...").
  _requestLock = Promise.resolve();
  // Suppresses the "no child device list" warning after the first one (one warning per process).
  _childListWarningShown = false;
  tpLinkCipher;
  newTpLinkCipher;
  tpapCipher;
  ERROR_CODES = {
    "0": "Success",
    "-1010": "Invalid Public Key Length",
    "-1012": "Invalid terminalUUID",
    "-1501": "Invalid Request or Credentials",
    "1002": "Incorrect Request",
    "-1003": "JSON formatting error ",
    "9999": "Session Timeout",
    "-1301": "Device Error",
    "1100": "Handshake Failed",
    "1111": "Login Failed",
    "1112": "Http Transport Failed",
    "1200": "Multiple Requests Failed",
    "-1004": "JSON Encode Failed",
    "-1005": "AES Decode Failed",
    "-1006": "Request Length Error",
    "-2101": "Account Error",
    "-1": "ERR_COMMON_FAILED",
    "1000": "ERR_NULL_TRANSPORT",
    "1001": "ERR_CMD_COMMAND_CANCEL",
    "-1001": "ERR_UNSPECIFIC",
    "-1002": "ERR_UNKNOWN_METHOD",
    "-1007": "ERR_CLOUD_FAILED",
    "-1008": "ERR_PARAMS",
    "-1101": "ERR_SESSION_PARAM",
    "-1201": "ERR_QUICK_SETUP",
    "-1302": "ERR_DEVICE_NEXT_EVENT",
    "-1401": "ERR_FIRMWARE",
    "-1402": "ERR_FIRMWARE_VER_ERROR",
    "-1601": "ERR_TIME",
    "-1602": "ERR_TIME_SYS",
    "-1603": "ERR_TIME_SAVE",
    "-1701": "ERR_WIRELESS",
    "-1702": "ERR_WIRELESS_UNSUPPORTED",
    "-1801": "ERR_SCHEDULE",
    "-1802": "ERR_SCHEDULE_FULL",
    "-1803": "ERR_SCHEDULE_CONFLICT",
    "-1804": "ERR_SCHEDULE_SAVE",
    "-1805": "ERR_SCHEDULE_INDEX",
    "-1901": "ERR_COUNTDOWN",
    "-1902": "ERR_COUNTDOWN_CONFLICT",
    "-1903": "ERR_COUNTDOWN_SAVE",
    "-2001": "ERR_ANTITHEFT",
    "-2002": "ERR_ANTITHEFT_CONFLICT",
    "-2003": "ERR_ANTITHEFT_SAVE",
    "-2201": "ERR_STAT",
    "-2202": "ERR_STAT_SAVE",
    "-2301": "ERR_DST",
    "-2302": "ERR_DST_SAVE",
    "1003": "KLAP"
  };
  port = 80;
  useHttps = false;
  _httpsAgent;
  getBaseUrl() {
    const proto = this.useHttps ? "https" : "http";
    const isDefault = this.useHttps && this.port === 443 || !this.useHttps && this.port === 80;
    const suffix = isDefault ? "" : ":" + this.port;
    return `${proto}://${this.ip}${suffix}`;
  }
  getHttpsAgent() {
    if (!this.useHttps) return void 0;
    if (!this._httpsAgent) {
      this._httpsAgent = new import_https.default.Agent({ rejectUnauthorized: false });
    }
    return this._httpsAgent;
  }
  encryptCredentials(email, password) {
    this.encodedPassword = import_tpLinkCipher.default.mime_encoder(password);
    this.encodedEmail = this.sha_digest_username(email);
    this.encodedEmail = import_tpLinkCipher.default.mime_encoder(this.encodedEmail);
  }
  sha_digest_username(data) {
    const digest = this._crypto.createHash("sha1").update(data).digest("hex");
    return digest;
  }
  calc_auth_hash(username, password) {
    this.log.debug('calc_auth_hash v2: username="' + username + '" length=' + username.length + " password_length=" + password.length);
    const usernameDigest = this._crypto.createHash("sha1").update(Buffer.from(username.normalize("NFKC"))).digest();
    const passwordDigest = this._crypto.createHash("sha1").update(Buffer.from(password.normalize("NFKC"))).digest();
    return this._crypto.createHash("sha256").update(Buffer.concat([usernameDigest, passwordDigest])).digest();
  }
  calc_auth_hash_v1(username, password) {
    this.log.debug('calc_auth_hash v1: username="' + username + '" length=' + username.length + " password_length=" + password.length);
    const usernameMd5 = this._crypto.createHash("md5").update(Buffer.from(username.normalize("NFKC"))).digest();
    const passwordMd5 = this._crypto.createHash("md5").update(Buffer.from(password.normalize("NFKC"))).digest();
    return this._crypto.createHash("md5").update(Buffer.concat([usernameMd5, passwordMd5])).digest();
  }
  createKeyPair() {
    const { publicKey, privateKey } = this._crypto.generateKeyPairSync("rsa", {
      publicKeyEncoding: {
        type: "spki",
        format: "pem"
      },
      privateKeyEncoding: {
        type: "pkcs1",
        format: "pem"
      },
      modulusLength: 1024
    });
    this.privateKey = privateKey;
    this.publicKey = publicKey.toString("utf8");
  }
  //old tapo requests
  async handshake() {
    const URL = this.getBaseUrl() + "/app";
    this.log.debug("Old AES handshake URL: " + URL);
    const payload = {
      method: "handshake",
      params: {
        key: this.publicKey,
        requestTimeMils: Math.round(Date.now() * 1e3)
      }
    };
    this.log.debug("Old Handshake P100 on host: " + this.ip);
    const headers = {
      Connection: "Keep-Alive"
    };
    const config = {
      timeout: 5e3,
      headers
    };
    await this._axios.post(URL, payload, config).then((res) => {
      this.log.debug("Received Old Handshake P100 on host response: " + this.ip);
      if (res.data.error_code || res.status !== 200) {
        return this.handleError(res.data.error_code ? res.data.error_code : res.status, "172");
      }
      try {
        const encryptedKey = res.data.result.key.toString("utf8");
        this.decode_handshake_key(encryptedKey);
        if (res.headers["set-cookie"]) {
          this.cookie = res.headers["set-cookie"][0].split(";")[0];
        }
        return;
      } catch (error) {
        return this.handleError(res.data.error_code, "106");
      }
    }).catch((error) => {
      this.log.debug("111 Error: " + (error ? error.message : ""));
      throw error;
    });
  }
  async login() {
    const URL = this.getBaseUrl() + "/app";
    this.log.debug("Old AES login URL: " + URL);
    const payload = '{"method": "login_device","params": {"username": "' + this.encodedEmail + '","password": "' + this.encodedPassword + '"},"requestTimeMils": ' + Math.round(Date.now() * 1e3) + "};";
    const headers = {
      Cookie: this.cookie,
      Connection: "Keep-Alive"
    };
    this.log.debug("Old Login to P100 with url " + URL);
    this.log.debug("Headers " + JSON.stringify(headers));
    this.log.debug("Cipher: " + this.tpLinkCipher);
    if (!this.tpLinkCipher) {
      throw new Error("No cipher available for login on " + this.ip);
    }
    const encryptedPayload = this.tpLinkCipher.encrypt(payload);
    const securePassthroughPayload = {
      method: "securePassthrough",
      params: {
        request: encryptedPayload
      }
    };
    const config = {
      headers,
      timeout: this._timeout * 1e3
    };
    this.log.debug("Post request");
    await this._axios.post(URL, securePassthroughPayload, config).then((res) => {
      if (res.data.error_code || res.status !== 200) {
        return this.handleError(res.data.error_code ? res.data.error_code : res.status, "226");
      }
      const decryptedResponse = this.tpLinkCipher.decrypt(res.data.result.response);
      this.log.debug("Decrypted Response: " + decryptedResponse);
      try {
        const response = JSON.parse(decryptedResponse);
        if (response.error_code !== 0) {
          return this.handleError(res.data.error_code, "152");
        }
        this.token = response.result.token;
        return;
      } catch (error) {
        return this.handleError(JSON.parse(decryptedResponse).error_code, "157");
      }
    }).catch((error) => {
      this.log.debug("Error Login: " + (error ? error.message : ""));
      throw error;
    });
  }
  async raw_request(path, data, responseType, params) {
    const URL = this.getBaseUrl() + "/app/" + path;
    this.log.debug("KLAP raw_request URL: " + URL);
    const headers = {
      Connection: "Keep-Alive",
      Host: this.ip,
      Accept: "*/*",
      "Content-Type": "application/octet-stream"
    };
    if (this.cookie) {
      headers.Cookie = this.cookie;
    }
    const config = {
      timeout: 5e3,
      responseType,
      headers,
      params
    };
    this.log.debug("Raw request to P100 with url " + URL);
    this.log.debug("Data: " + data.toString("hex"));
    this.log.debug("Headers: " + JSON.stringify(headers));
    this.log.debug("Params: " + JSON.stringify(params));
    this.log.debug("Cipher: " + this.tpLinkCipher);
    return this._axios.post(URL, data, config).then((res) => {
      this.log.debug("Received request on host response: " + this.ip);
      if (res.data.error_code || res.status !== 200) {
        return this.handleError(res.data.error_code ? res.data.error_code : res.status, "273");
      }
      try {
        if (res.headers && res.headers["set-cookie"]) {
          this.log.debug("Handshake 1 cookie: " + JSON.stringify(res.headers["set-cookie"][0]));
          this.cookie = res.headers["set-cookie"][0].split(";")[0];
          this.tplink_timeout = Number(res.headers["set-cookie"][0].split(";")[1]);
        }
        return res.data;
      } catch (error) {
        return this.handleError(res.data.error_code, "318");
      }
    }).catch((error) => {
      this.log.debug("276 Error: " + (error?.message || error) + " " + this.ip);
      if (error?.message?.indexOf("403") > -1) {
        this.reAuthenticate();
      }
      return false;
    });
  }
  decode_handshake_key(key) {
    const buff = Buffer.from(key, "base64");
    const decoded = this._crypto.privateDecrypt(
      {
        key: this.privateKey,
        padding: this._crypto.constants.RSA_PKCS1_PADDING
      },
      buff
    );
    const b_arr = decoded.slice(0, 16);
    const b_arr2 = decoded.slice(16, 32);
    this.tpLinkCipher = new import_tpLinkCipher.default(this.log, b_arr, b_arr2);
  }
  //new tapo klap requests
  async handshake_new() {
    this.log.debug("Trying new handshake");
    const local_seed = this._crypto.randomBytes(16);
    const options = {
      method: "POST",
      hostname: this.ip,
      port: this.port,
      path: "/app/handshake1",
      headers: {
        Connection: "Keep-Alive",
        "Content-Type": "application/octet-stream",
        "Content-Length": local_seed.length
      },
      agent: this.useHttps ? new import_https.default.Agent({ keepAlive: true, rejectUnauthorized: false }) : new import_http.default.Agent({ keepAlive: true })
    };
    this.log.debug("KLAP handshake1 " + (this.useHttps ? "https" : "http") + "://" + this.ip + ":" + this.port + "/app/handshake1");
    const response = await new Promise((resolve, reject) => {
      const requester = this.useHttps ? import_https.default : import_http.default;
      const request = requester.request(options, (res) => {
        const chunks = [];
        if (res.headers && res.headers["set-cookie"]) {
          this.cookie = res.headers["set-cookie"][0].split(";")[0];
        }
        res.on("data", (chunk) => {
          chunks.push(chunk);
        });
        res.on("end", (chunk) => {
          const body = Buffer.concat(chunks);
          this.log.debug("handshake1 status=" + res.statusCode + " body_length=" + body.length);
          if (res.statusCode === 403) {
            this.log.debug("handshake1 " + this.ip + ": HTTP 403 - device does not support KLAP, will try TPAP");
            resolve(Buffer.from(""));
            return;
          }
          if (res.statusCode !== 200) {
            this.log.error("handshake1 " + this.ip + ": HTTP " + res.statusCode);
            resolve(Buffer.from(""));
            return;
          }
          resolve(body);
        });
        res.on("error", (error) => {
          this.log.debug("handshake1 response error: " + error);
          resolve(Buffer.from(""));
        });
      }).on("error", (error) => {
        this.log.debug("handshake1 connection error: " + error);
        resolve(Buffer.from(""));
      });
      request.write(local_seed);
      request.end();
    });
    if (!response || !response.subarray) {
      this.log.debug("New Handshake 1 failed: empty response from " + this.ip);
      throw new Error("New Handshake 1 failed: empty response from " + this.ip);
    }
    this.log.debug("Handshake 1 response: " + response.toString("hex"));
    const remote_seed = response.subarray(0, 16);
    const server_hash = response.subarray(16);
    this.log.debug("remote seed: " + remote_seed.toString("hex"));
    this.log.debug("server hash: " + server_hash.toString("hex"));
    this.log.debug("Extracted hashes");
    let auth_hash = void 0;
    const calcSeedHash = (ah, version) => {
      const payload = version === 1 ? Buffer.concat([local_seed, ah]) : Buffer.concat([local_seed, remote_seed, ah]);
      return this._crypto.createHash("sha256").update(payload).digest();
    };
    const matchesServer = (hash) => hash.toString("hex") === server_hash.toString("hex");
    const candidates = [
      [this.email, this.password, "user", 2],
      [this.email, this.password, "user", 1],
      ["", "", "empty", 2],
      ["", "", "empty", 1],
      ["test@tp-link.net", "test", "test", 2],
      ["test@tp-link.net", "test", "test", 1]
    ];
    let matchedVersion = 0;
    for (const [email, password, label, version] of candidates) {
      const ah = version === 1 ? this.calc_auth_hash_v1(email, password) : this.calc_auth_hash(email, password);
      const hash = calcSeedHash(ah, version);
      const match = matchesServer(hash);
      this.log.debug(
        "Auth candidate " + this.ip + ": v" + version + " " + label + " hash=" + hash.toString("hex").substring(0, 16) + "... match=" + match
      );
      if (match) {
        this.log.info("KLAP v" + version + " handshake successful for " + this.ip + " with " + label);
        auth_hash = ah;
        matchedVersion = version;
        break;
      }
    }
    if (!auth_hash) {
      const msg = "Handshake 1 failed " + this.ip + " server_hash=" + server_hash.toString("hex") + " response_length=" + response.length;
      this.log.debug(msg);
      throw new Error(msg);
    }
    this.klap_version = matchedVersion;
    const handshake2Payload = matchedVersion === 1 ? Buffer.concat([remote_seed, auth_hash]) : Buffer.concat([remote_seed, local_seed, auth_hash]);
    const req = this._crypto.createHash("sha256").update(handshake2Payload).digest();
    return this.raw_request("handshake2", req, "text").then((res) => {
      this.log.debug("New Handshake 2 successful: " + res);
      this.newTpLinkCipher = new import_newTpLinkCipher.default(local_seed, remote_seed, auth_hash, this.log);
      this.log.debug("New Init cipher successful");
      return;
    });
  }
  //TPAP/SPAKE2+ handshake for newer firmware devices
  async handshake_tpap() {
    this.log.debug("Trying TPAP/SPAKE2+ handshake for " + this.ip);
    this.tpapCipher = new import_tpapCipher.default(this.log, this.ip, this.email, this.password, this.deviceMac, this.port, this.useHttps);
    let pakeList = [2];
    let userHashType = 0;
    try {
      const discoverRes = await this._axios.post(this.getBaseUrl() + "/", {
        method: "login",
        params: { sub_method: "discover" }
      }, { timeout: 5e3, httpsAgent: this.getHttpsAgent() });
      const tpap = discoverRes.data?.result?.tpap;
      if (tpap?.pake) {
        pakeList = tpap.pake;
        if (tpap.mac) {
          this.deviceMac = tpap.mac;
        }
        if (tpap.user_hash_type != null) {
          userHashType = tpap.user_hash_type;
        }
        this.log.debug("TPAP discover: pake=" + JSON.stringify(pakeList) + " mac=" + this.deviceMac + " user_hash_type=" + userHashType);
      }
    } catch (e) {
      this.log.debug("TPAP discover failed, using defaults: " + e.message);
    }
    await this.tpapCipher.handshake(pakeList, userHashType);
    this.is_tpap = true;
    this.is_klap = false;
  }
  async turnOff() {
    const payload = '{"method": "set_device_info","params": {"device_on": false},"terminalUUID": "' + this.terminalUUID + '","requestTimeMils": ' + Math.round(Date.now() * 1e3) + "};";
    return this.sendRequest(payload);
  }
  async turnOn() {
    const payload = '{"method": "set_device_info","params": {"device_on": true},"terminalUUID": "' + this.terminalUUID + '","requestTimeMils": ' + Math.round(Date.now() * 1e3) + "};";
    return this.sendRequest(payload);
  }
  /**
   * Requests the child device list of a hub (SMART.KASAHUB, SMART.TAPOHUB) and returns the
   * complete response envelope, i.e. the object with `error_code` and `result.child_device_list`.
   * Callers check `error_code` and feed the untouched `result` into json2iob.
   *
   * This must not go through sendRequest(): for TPAP and legacy logins that method reduces every
   * answer to a boolean, which made hubs appear as "childless".
   */
  async getChildDevices() {
    try {
      const result = await this.sendCommandEnvelope("get_child_device_list", { start_index: 0 });
      if (result && Number(result.error_code) === 0) {
        this._childListWarningShown = false;
        return result;
      }
    } catch (error) {
      this.log.debug(`get_child_device_list failed on ${this.ip}: ${error?.message || error}`);
    }
    try {
      return await this.sendCommandEnvelope("getChildDeviceList", { childControl: { start_index: 0 } });
    } catch (error) {
      if (!this._childListWarningShown) {
        this._childListWarningShown = true;
        this.log.warn(
          `Hub ${this.ip} did not deliver a child device list, its child devices are not available: ${error?.message || error}`
        );
      }
      return { error_code: -1, message: error?.message || String(error) };
    }
  }
  async setPowerStateChild(deviceId, state) {
    const payload = {
      method: "controlChild",
      params: {
        childControl: {
          device_id: deviceId,
          request_data: {
            method: "set_device_info",
            params: { device_on: state },
            requestTimeMils: Math.round(Date.now() * 1e3),
            terminalUUID: this.terminalUUID
          }
        }
      }
    };
    return this.sendRequest(JSON.stringify(payload));
  }
  async setPowerState(state) {
    if (state) {
      return this.turnOn();
    } else {
      return this.turnOff();
    }
  }
  async getDeviceInfo(force) {
    if (!force) {
      return new Promise((resolve) => {
        resolve(this.getSysInfo());
      });
    }
    const URL = this.getBaseUrl() + "/app?token=" + this.token;
    this.log.debug("getDeviceInfo URL: " + URL);
    const payload = '{"method": "get_device_info","requestTimeMils": ' + Math.round(Date.now() * 1e3) + "};";
    const headers = {
      Cookie: this.cookie
    };
    if (this.tpLinkCipher) {
      const encryptedPayload = this.tpLinkCipher.encrypt(payload);
      const securePassthroughPayload = {
        method: "securePassthrough",
        params: {
          request: encryptedPayload
        }
      };
      const config = {
        headers,
        timeout: this._timeout * 1e3
      };
      return this._axios.post(URL, securePassthroughPayload, config).then((res) => {
        if (res.data.error_code) {
          if ((res.data.error_code === "9999" || res.data.error_code === 9999) && this._reconnect_counter <= 3) {
            this.log.error(" Error Code: " + res.data.error_code + ", " + this.ERROR_CODES[res.data.error_code]);
            this.log.debug("Trying to reconnect...");
            return this.reconnect().then(() => {
              return this.getDeviceInfo();
            });
          }
          this._reconnect_counter = 0;
          return this.handleError(res.data.error_code, "326");
        }
        const decryptedResponse = this.tpLinkCipher.decrypt(res.data.result.response);
        try {
          const response = JSON.parse(decryptedResponse);
          if (response.error_code !== 0) {
            return this.handleError(response.error_code, "333");
          }
          this.setSysInfo(response.result);
          this.log.debug("Device Info: ", response.result);
          return this.getSysInfo();
        } catch (error) {
          this.log.debug(error?.stack || error);
          return this.handleError(JSON.parse(decryptedResponse).error_code, "340");
        }
      }).catch((error) => {
        this.log.debug("371 Error: " + (error?.message || error));
        return error;
      });
    } else if (this.newTpLinkCipher) {
      const data = this.newTpLinkCipher.encrypt(payload);
      const URL2 = this.getBaseUrl() + "/app/request";
      this.log.debug("KLAP getDeviceInfo URL: " + URL2);
      const headers2 = {
        Connection: "Keep-Alive",
        Host: this.ip,
        Accept: "*/*",
        "Content-Type": "application/octet-stream"
      };
      if (this.cookie) {
        headers2.Cookie = this.cookie;
      }
      const config = {
        timeout: 5e3,
        responseType: "arraybuffer",
        headers: headers2,
        params: { seq: data.seq.toString() }
      };
      return this._axios.post(URL2, data.encryptedPayload, config).then((res) => {
        if (res.data.error_code) {
          return this.handleError(res.data.error_code, "309");
        }
        try {
          if (res.headers && res.headers["set-cookie"]) {
            this.cookie = res.headers["set-cookie"][0].split(";")[0];
          }
          const decrypted = this.newTpLinkCipher.decrypt(res.data);
          const response = JSON.parse(decrypted);
          if (response.error_code !== 0) {
            return this.handleError(response.error_code, "333");
          }
          this.setSysInfo(response.result);
          this.log.debug("Device Info: ", response.result);
          return this.getSysInfo();
        } catch (error) {
          this.log.debug("Decrypt/parse error: " + error.message);
          this.log.debug("Status: " + res.status);
          return this.handleError(res.data?.error_code || error.message, "480");
        }
      }).catch((error) => {
        this.log.debug("469 Error: " + (error?.message || error));
        if (error?.message?.indexOf("403") > -1) {
          this.reAuthenticate();
        }
        return error;
      });
    } else if (this.tpapCipher && this.tpapCipher.isReady) {
      return this.handleTpapRequest(payload).then((response) => {
        if (!response || response.error_code !== void 0 && response.error_code !== 0) {
          return this.handleError(response?.error_code || "unknown", "tpap_getDeviceInfo");
        }
        this.setSysInfo(response.result);
        this.log.debug("Device Info: ", response.result);
        return this.getSysInfo();
      }).catch(async (error) => {
        const status = error.response?.status;
        const code = error.code;
        const needsReconnect = status === 401 || status === 403 || code === "ECONNABORTED" || code === "ETIMEDOUT" || code === "ECONNREFUSED" || code === "ECONNRESET";
        if (needsReconnect && this._reconnect_counter <= 3) {
          this.log.debug("TPAP request failed (" + (status || code) + "), reconnecting...");
          this._reconnect_counter++;
          try {
            await this.handshake_tpap();
            const response = await this.handleTpapRequest(payload);
            if (!response || response.error_code !== void 0 && response.error_code !== 0) {
              return this.handleError(response?.error_code || "unknown", "tpap_getDeviceInfo_retry");
            }
            this._reconnect_counter = 0;
            this.setSysInfo(response.result);
            return this.getSysInfo();
          } catch (retryError) {
            this.log.debug("TPAP reconnect failed: " + retryError.message);
            return retryError;
          }
        }
        this.log.debug("TPAP getDeviceInfo Error: " + (error ? error.message : ""));
        this._reconnect_counter = 0;
        return error;
      });
    } else {
      return new Promise((resolve, reject) => {
        reject(new Error("No cipher available for " + this.ip));
      });
    }
  }
  /**
   * Cached value of `sysinfo.device_id`  if set.
   */
  get id() {
    if (this.getSysInfo()) {
      return this.getSysInfo().device_id;
    }
    return "";
  }
  /**
   * Cached value of `sysinfo.device_id`  if set.
   */
  get name() {
    if (this.getSysInfo()) {
      return Buffer.from(this.getSysInfo().nickname, "base64").toString("utf8");
    }
    return "";
  }
  get model() {
    if (this.getSysInfo()) {
      return this.getSysInfo().model;
    }
    return "";
  }
  get serialNumber() {
    if (this.getSysInfo()) {
      return this.getSysInfo().hw_id;
    }
    return "";
  }
  get firmwareRevision() {
    if (this.getSysInfo()) {
      return this.getSysInfo().fw_ver;
    }
    return "";
  }
  get hardwareRevision() {
    if (this.getSysInfo()) {
      return this.getSysInfo().hw_ver;
    }
    return "";
  }
  setSysInfo(sysInfo) {
    this._plugSysInfo = sysInfo;
    this._plugSysInfo.last_update = Date.now();
  }
  getSysInfo() {
    return this._plugSysInfo;
  }
  handleError(errorCode, line) {
    const errorMessage = this.ERROR_CODES[errorCode];
    if (errorCode === 0 || errorCode === "0") {
      return true;
    } else if (typeof errorCode === "number" && errorCode === 1003) {
      this.log.info("Trying KLAP Auth");
      this.is_klap = true;
    } else {
      const msg = line + " Error Code: " + errorCode + ", " + errorMessage + " " + this.ip;
      if (msg === this._lastErrorMessage) {
        this.log.debug(msg);
      } else {
        this._lastErrorMessage = msg;
        this.log.error(msg);
      }
    }
    return false;
  }
  async sendRequest(payload) {
    if (this.tpapCipher && this.tpapCipher.isReady) {
      return this.handleTpapRequest(payload).then((result) => {
        return result ? true : false;
      }).catch((error) => {
        if (error.message && error.message.indexOf("9999") > 0 && this._reconnect_counter <= 3) {
          return this.tpapReconnect().then(() => {
            return this.handleTpapRequest(payload).then((result) => {
              return result ? true : false;
            });
          });
        }
        this._reconnect_counter = 0;
        return false;
      });
    } else if (this.tpLinkCipher) {
      return this.handleRequest(payload).then((result) => {
        return result ? true : false;
      }).catch((error) => {
        if (error.message && error.message.indexOf("9999") > 0 && this._reconnect_counter <= 3) {
          return this.reconnect().then(() => {
            return this.handleRequest(payload).then((result) => {
              return result ? true : false;
            });
          });
        }
        this._reconnect_counter = 0;
        return false;
      });
    } else {
      return this.handleKlapRequest(payload).then((result) => {
        return result;
      }).catch((error) => {
        if (error.message && error.message.indexOf("9999") > 0 && this._reconnect_counter <= 3) {
          return this.newReconnect().then(() => {
            return this.handleKlapRequest(payload).then((result) => {
              return result ? true : false;
            });
          });
        }
        this._reconnect_counter = 0;
        return false;
      });
    }
  }
  handleRequest(payload) {
    const URL = this.getBaseUrl() + "/app?token=" + this.token;
    this.log.debug("handleRequest URL: " + URL);
    const headers = {
      Cookie: this.cookie,
      Connection: "Keep-Alive"
    };
    if (this.tpLinkCipher) {
      const encryptedPayload = this.tpLinkCipher.encrypt(payload);
      const securePassthroughPayload = {
        method: "securePassthrough",
        params: {
          request: encryptedPayload
        }
      };
      const config = {
        headers,
        timeout: this._timeout * 1e3
      };
      return this._axios.post(URL, securePassthroughPayload, config).then((res) => {
        if (res.data.error_code) {
          if (res.data.error_code === "9999" || res.data.error_code === 9999 && this._reconnect_counter <= 3) {
            this.log.error(" Error Code: " + res.data.error_code + ", " + this.ERROR_CODES[res.data.error_code]);
            this.log.debug("Trying to reconnect...");
            return this.reconnect().then(() => {
              return this.getDeviceInfo();
            });
          }
          this._reconnect_counter = 0;
          return this.handleError(res.data.error_code, "357");
        }
        const decryptedResponse = this.tpLinkCipher.decrypt(res.data.result.response);
        try {
          const response = JSON.parse(decryptedResponse);
          this.log.debug(response);
          if (response.error_code !== 0) {
            return this.handleError(response.error_code, "364");
          }
          return response;
        } catch (error) {
          return this.handleError(JSON.parse(decryptedResponse).error_code, "368");
        }
      }).catch((error) => {
        return this.handleError(error.message, "656");
      });
    }
    return new Promise((resolve, reject) => {
      reject();
    });
  }
  /** Run fn while holding the per-device request lock, so encrypt→send→decrypt
   * of one request completes before the next starts (avoids KLAP/TPAP seq races). */
  runExclusive(fn) {
    const run = this._requestLock.then(fn, fn);
    this._requestLock = run.then(
      () => void 0,
      () => void 0
    );
    return run;
  }
  handleKlapRequest(payload) {
    return this.runExclusive(() => {
      if (this.newTpLinkCipher) {
        const data = this.newTpLinkCipher.encrypt(payload);
        return this.raw_request("request", data.encryptedPayload, "arraybuffer", { seq: data.seq.toString() }).then((res) => {
          if (!res || !Buffer.isBuffer(res)) {
            const responseData = res?.response?.data;
            if (responseData && Buffer.isBuffer(responseData)) {
              try {
                const decrypted = JSON.parse(this.newTpLinkCipher.decrypt(responseData));
                this.log.debug("KLAP HTTP error but decrypted device response: " + JSON.stringify(decrypted));
                return this.handleError(decrypted.error_code || res.status || res.message, "671d");
              } catch (e) {
                this.log.debug("KLAP could not decrypt error response: " + e.message);
              }
            }
            this.log.debug("KLAP request returned non-buffer response: " + typeof res);
            return false;
          }
          return JSON.parse(this.newTpLinkCipher.decrypt(res));
        }).catch((error) => {
          return this.handleError(error.message, "671");
        });
      }
      return new Promise((resolve, reject) => {
        reject();
      });
    });
  }
  async handleTpapRequest(payload) {
    return this.runExclusive(async () => {
      if (!this.tpapCipher || !this.tpapCipher.isReady) {
        throw new Error("TPAP cipher not ready");
      }
      const encrypted = this.tpapCipher.encrypt(payload);
      const url = this.tpapCipher.sessionUrl;
      const config = {
        timeout: this._timeout * 1e3,
        responseType: "arraybuffer",
        headers: {
          "Content-Type": "application/octet-stream",
          Connection: "Keep-Alive"
        }
      };
      const res = await this._axios.post(url, encrypted.data, config);
      const responseData = Buffer.isBuffer(res.data) ? res.data : Buffer.from(res.data);
      const decrypted = this.tpapCipher.decrypt(responseData);
      return JSON.parse(decrypted);
    });
  }
  async reconnect() {
    this._reconnect_counter++;
    return this.handshake().then(() => {
      this.login().then(() => {
        return;
      });
    });
  }
  async newReconnect() {
    this._reconnect_counter++;
    return this.handshake_new().then(() => {
      return;
    });
  }
  async tpapReconnect() {
    this._reconnect_counter++;
    return this.handshake_tpap();
  }
  /**
   * Sends a device command and returns the complete response envelope (`error_code` + `result`).
   * Picks the transport of the current login (TPAP, legacy or KLAP), retries once after a
   * reconnect when the session has expired, and rejects on transport errors.
   */
  async sendCommandEnvelope(method, params) {
    const payload = JSON.stringify({
      method,
      params: params || {},
      terminalUUID: this.terminalUUID,
      requestTimeMils: Math.round(Date.now() * 1e3)
    });
    const handler = this.tpapCipher && this.tpapCipher.isReady ? () => this.handleTpapRequest(payload) : this.tpLinkCipher ? () => this.handleRequest(payload) : () => this.handleKlapRequest(payload);
    const doReconnect = this.tpapCipher && this.tpapCipher.isReady ? () => this.tpapReconnect() : this.tpLinkCipher ? () => this.reconnect() : () => this.newReconnect();
    try {
      const response = await handler();
      this._reconnect_counter = 0;
      return response;
    } catch (error) {
      const code = error.code;
      const shouldReconnect = error.message?.includes("9999") || error.response?.status === 401 || error.response?.status === 403 || error.message?.includes("TPAP cipher not ready") || code === "ECONNABORTED" || code === "ETIMEDOUT" || code === "ECONNREFUSED" || code === "ECONNRESET";
      if (shouldReconnect && this._reconnect_counter <= 3) {
        this._reconnect_counter++;
        await doReconnect();
        const response = await handler();
        this._reconnect_counter = 0;
        return response;
      }
      this._reconnect_counter = 0;
      throw error;
    }
  }
  // Generic command method - returns the `result` of the response, or the whole envelope
  // (e.g. an error_code) when the device did not wrap its answer in `result`.
  async sendCommand(method, params) {
    const response = await this.sendCommandEnvelope(method, params);
    return response?.result ?? response;
  }
  // --- Plug features ---
  async setLedEnabled(enabled) {
    return this.sendCommand("set_led_info", { led_rule: enabled ? "always" : "never" });
  }
  async getLedInfo() {
    return this.sendCommand("get_led_info");
  }
  async setAutoOff(enabled) {
    return this.sendCommand("set_auto_off_config", { enable: enabled });
  }
  async setAutoOffDelay(minutes) {
    return this.sendCommand("set_auto_off_config", { enable: true, delay_min: minutes });
  }
  async setChildProtection(enabled) {
    return this.sendCommand("set_child_protection", { enable: enabled });
  }
  async setPowerProtection(enabled) {
    return this.sendCommand("set_protection_power", { enabled });
  }
  async setPowerProtectionThreshold(watts) {
    return this.sendCommand("set_protection_power", { enabled: true, protection_power: watts });
  }
  async getEmeterData() {
    return this.sendCommand("get_emeter_data");
  }
  // --- Light features ---
  async setLightEffect(effectId) {
    if (effectId === "off" || effectId === "Off") {
      return this.sendCommand("set_dynamic_light_effect_rule_enable", { enable: false });
    }
    return this.sendCommand("set_dynamic_light_effect_rule_enable", { enable: true, id: effectId });
  }
  async setGradualOnOff(enabled) {
    return this.sendCommand("set_on_off_gradually_info", {
      on_state: { enable: enabled },
      off_state: { enable: enabled }
    });
  }
  // --- Fan features ---
  async setFanSpeedLevel(level) {
    return this.sendCommand("set_device_info", { device_on: level > 0, fan_speed_level: level });
  }
  async setFanSleepMode(enabled) {
    return this.sendCommand("set_device_info", { fan_sleep_mode_on: enabled });
  }
  // --- Hub alarm ---
  async playAlarm() {
    return this.sendCommand("play_alarm");
  }
  async stopAlarm() {
    return this.sendCommand("stop_alarm");
  }
  async setAlarmVolume(volume) {
    return this.sendCommand("set_alarm_configure", { volume });
  }
  async setAlarmDuration(duration) {
    return this.sendCommand("set_alarm_configure", { duration });
  }
  // --- Thermostat ---
  async setTargetTemperature(temp) {
    return this.sendCommand("set_device_info", { target_temp: temp, frost_protection_on: false });
  }
  async setTemperatureOffset(offset) {
    return this.sendCommand("set_device_info", { temp_offset: offset });
  }
  async setFrostProtection(enabled) {
    return this.sendCommand("set_device_info", { frost_protection_on: enabled });
  }
  // --- Firmware ---
  async setAutoUpdate(enabled) {
    return this.sendCommand("set_auto_update_info", { enable: enabled });
  }
  // --- Generic child device command ---
  async sendChildCommand(deviceId, method, params) {
    return this.sendCommand("controlChild", {
      childControl: {
        device_id: deviceId,
        request_data: {
          method,
          params: params || {},
          requestTimeMils: Math.round(Date.now() * 1e3),
          terminalUUID: this.terminalUUID
        }
      }
    });
  }
  // SMART-protocol hubs (KH100, H100) expect control_child/requestData, not the
  // camera-style controlChild/childControl envelope used by sendChildCommand.
  async sendHubChildCommand(deviceId, method, params) {
    return this.sendCommand("control_child", {
      device_id: deviceId,
      requestData: { method, params: params || {} }
    });
  }
  async reAuthenticate() {
    this.log.debug("Reauthenticating " + this.ip);
    try {
      if (this.is_tpap) {
        await this.handshake_tpap();
        this.log.debug("TPAP Authenticated successfully " + this.ip);
      } else if (this.is_klap) {
        await this.handshake_new();
        this.log.debug("KLAP Authenticated successfully " + this.ip);
      } else {
        await this.handshake();
        await this.login();
        this.log.debug("Authenticated successfully " + this.ip);
      }
    } catch (error) {
      this.log.debug("Reauthenticate failed " + this.ip + ": " + (error?.message || error || "unknown"));
      throw error;
    }
  }
}
//# sourceMappingURL=p100.js.map
