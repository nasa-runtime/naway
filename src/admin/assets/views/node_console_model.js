const encoder = new TextEncoder();
const identifier = /^[A-Za-z0-9_.-]{1,128}$/;
const decimal = /^(?:0|[1-9][0-9]{0,19})$/;
const original =
  /^node-console\.([1-9][0-9]{0,19})\.([0-9a-f]{32})\.([0-9a-f]{64})$/;
const centerBackends = [
  "nacos_discovery",
  "consul",
  "eureka",
  "dns",
  "kubernetes",
  "nacos_configuration",
];

/**
 * 业务作用：验证固定中心观测的完整分母，开关和查询成功均不授予持续连接承诺。
 * 参数说明：
 * - value：节点独立报告的低敏中心观测，旧节点可以不提供。
 * 返回：完整固定六后端与精确查询计数合法时为真；矛盾摘要整体拒绝。
 */
export function centerObservationsValid(value) {
  if (value == null) {
    return true;
  }
  return (
    value.schema_version === 1 &&
    Array.isArray(value.centers) &&
    value.centers.length === 6 &&
    value.centers.every((row, index) => {
      if (
        !row ||
        row.backend !== centerBackends[index] ||
        typeof row.enabled !== "boolean"
      ) {
        return false;
      }
      const counts = [row.sources, row.succeeded, row.failed, row.unknown];
      if (
        !counts.every(
          (count) => Number.isInteger(count) && count >= 0 && count <= 1000000,
        ) ||
        row.succeeded + row.failed + row.unknown !== row.sources ||
        (!row.enabled && row.sources !== 0)
      ) {
        return false;
      }
      if (
        row.enabled
          ? !Array.isArray(row.declaration_sha256) ||
            row.declaration_sha256.length !== 32 ||
            !row.declaration_sha256.every(
              (byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255,
            )
          : row.declaration_sha256 !== null
      ) {
        return false;
      }
      const observed = row.succeeded + row.failed;
      if (observed === 0) {
        return (
          row.newest_query_age_ms === null && row.oldest_query_age_ms === null
        );
      }
      return (
        Number.isInteger(row.newest_query_age_ms) &&
        Number.isInteger(row.oldest_query_age_ms) &&
        row.newest_query_age_ms >= 0 &&
        row.newest_query_age_ms <= row.oldest_query_age_ms &&
        row.oldest_query_age_ms <= 86400000
      );
    })
  );
}

/**
 * 业务作用：明确展示读取时的查询结果、未知分母和声明差异，避免把一次成功包装成当前连接正常。
 * 参数说明：
 * - value：已经通过完整结构验证的中心观测。
 * 返回：有限低敏说明；旧节点保持未知，不显示地址、凭据或配置正文。
 */
export function centerObservationLines(value) {
  if (value == null) {
    return ["节点未提供实际中心查询证据，连接状态未知。"];
  }
  if (!centerObservationsValid(value)) {
    throw new Error("中心查询观测不完整，请重新读取目录。");
  }
  const names = [
    "Nacos 注册发现",
    "Consul",
    "Eureka",
    "DNS",
    "Kubernetes",
    "Nacos 配置中心",
  ];
  return value.centers.map((row, index) => {
    if (!row.enabled) {
      return names[index] + "：关闭。";
    }
    const digest = row.declaration_sha256
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
    return (
      names[index] +
      "：来源 " +
      row.sources +
      "，最近读取成功 " +
      row.succeeded +
      "、失败 " +
      row.failed +
      "、未知 " +
      row.unknown +
      (row.oldest_query_age_ms === null
        ? "；尚无有效读取证据"
        : "；读取时查询年龄 " +
          row.newest_query_age_ms +
          "–" +
          row.oldest_query_age_ms +
          " 毫秒") +
      "；声明摘要 " +
      digest +
      "。"
    );
  });
}

/**
 * 业务作用：拒绝不完整节点条件，宽整数始终保持原十进制文本。
 * 参数说明：
 * - value：目录中的原节点、启动身份与配置版本。
 * 返回：完整条件为真，不把缺失或舍入值作为动作目标。
 */
export function targetValid(value) {
  return (
    value &&
    typeof value.node_id === "string" &&
    typeof value.boot_id === "string" &&
    identifier.test(value.node_id) &&
    identifier.test(value.boot_id) &&
    typeof value.config_version === "string" &&
    decimal.test(value.config_version) &&
    BigInt(value.config_version) <= 18446744073709551615n
  );
}

/**
 * 业务作用：验证完整授权分母和短期目录证明，不把缺席节点裁成健康子集。
 * 参数说明：
 * - value：固定领域目录的完整响应。
 * - family：本页来源或诊断领域。
 * - scope：本次明确选择的平台或工作区。
 * 返回：合法原目录；未知条件、重复成员、计数或期限不一致时拒绝整个读面。
 */
export function directory(value, family, scope) {
  if (
    value?.schema_version !== 1 ||
    value.execution_scope !== "cluster" ||
    value.family !== family ||
    value.scope !== scope ||
    !Array.isArray(value.nodes) ||
    value.nodes.length > 128 ||
    value.target_count !== value.nodes.length ||
    !Number.isInteger(value.available_count) ||
    value.available_count < 0 ||
    !Number.isInteger(value.valid_for_ms) ||
    value.valid_for_ms < 1 ||
    value.valid_for_ms > 6000 ||
    typeof value.server_time_ms !== "string" ||
    !decimal.test(value.server_time_ms) ||
    BigInt(value.server_time_ms) > 18446744073709551615n ||
    typeof value.limited_to_local !== "boolean" ||
    typeof value.directory_available !== "boolean"
  ) {
    throw new Error("节点目录不完整，不能继续使用旧条件。");
  }
  const names = new Set();
  for (const node of value.nodes) {
    if (
      typeof node.node_id !== "string" ||
      !node.node_id ||
      encoder.encode(node.node_id).length > 512 ||
      /[\x00-\x1f\x7f]/u.test(node.node_id) ||
      names.has(node.node_id) ||
      typeof node.availability !== "string" ||
      !/^[a-z_]{1,64}$/.test(node.availability) ||
      typeof node.can_request !== "boolean" ||
      !(
        node.role === null ||
        (typeof node.role === "string" && node.role.length <= 64)
      ) ||
      ![true, false, null].includes(node.discovery_enabled) ||
      ![true, false, null].includes(node.configuration_enabled) ||
      (node.config_fingerprint != null &&
        (typeof node.config_fingerprint !== "string" ||
          !/^[0-9a-f]{16}$/.test(node.config_fingerprint))) ||
      (scope !== "platform" && node.config_fingerprint != null) ||
      (node.target === null && node.config_fingerprint != null) ||
      !centerObservationsValid(node.center_observations) ||
      (scope !== "platform" && node.center_observations != null) ||
      (node.target === null && node.center_observations != null) ||
      !Number.isInteger(node.valid_for_ms) ||
      node.valid_for_ms < 0 ||
      node.valid_for_ms > 6000 ||
      (node.target !== null &&
        (!targetValid(node.target) || node.target.node_id !== node.node_id)) ||
      (node.can_request &&
        (!targetValid(node.target) || node.valid_for_ms === 0))
    ) {
      throw new Error("节点条件或完整分母不一致，请重新读取目录。");
    }
    names.add(node.node_id);
  }
  if (
    value.nodes.filter((node) => node.can_request).length !==
    value.available_count
  ) {
    throw new Error("节点可用计数不一致。");
  }
  return value;
}

/**
 * 业务作用：把原表单请求转成封闭用途，不向远端提供任意 URL、路径或请求头。
 * 参数说明：
 * - family：固定来源或诊断领域。
 * - path：原生表单的固定业务路径。
 * - options：显式方法、原文、原摘要与响应格式。
 * 返回：固定用途和可选原正文；未知路径、方法、条件或正文容量均拒绝。
 */
export function submission(family, path, options = {}) {
  const url = new URL(path, "https://console.invalid");
  if (url.origin !== "https://console.invalid" || url.hash) {
    throw new Error("节点用途路径不合法。");
  }
  const method = (options.method ?? "GET").toUpperCase();
  const headers = new Headers(options.headers);
  const etag = headers.get("If-Match");
  let purpose;
  if (family === "sources") {
    if (url.pathname === "/api/providers" && !url.search && method === "GET") {
      purpose = { by: "sources" };
    } else {
      const match =
        /^\/api\/providers\/([A-Za-z0-9_-]{1,64})\/(status|explain|export|dry-run|diff)$/.exec(
          url.pathname,
        );
      if (!match) {
        throw new Error("来源用途路径不合法。");
      }
      const [, source, action] = match;
      if (method === "GET" && action === "explain") {
        const offset = url.searchParams.get("offset");
        const limit = url.searchParams.get("limit");
        if (
          [...url.searchParams.keys()].length !== 2 ||
          !/^(?:0|[1-9][0-9]{0,9})$/.test(offset ?? "") ||
          !/^[1-9][0-9]{0,2}$/.test(limit ?? "") ||
          Number(offset) > 4294967295 ||
          Number(limit) > 128
        ) {
          throw new Error("来源解释分页不合法。");
        }
        purpose = {
          by: "source_explain",
          source,
          offset: Number(offset),
          limit: Number(limit),
          etag,
        };
      } else if (method === "GET" && !url.search && action === "status") {
        purpose = { by: "source_status", source };
      } else if (
        method === "GET" &&
        !url.search &&
        action === "export" &&
        etag
      ) {
        purpose = { by: "source_export", source, etag };
      } else if (
        method === "POST" &&
        !url.search &&
        ["dry-run", "diff"].includes(action) &&
        etag
      ) {
        const format = {
          "application/json": "json",
          "application/yaml": "yaml",
        }[headers.get("Content-Type")];
        if (!format) {
          throw new Error("来源候选格式不合法。");
        }
        purpose = {
          by: "source_candidate",
          source,
          etag,
          diff: action === "diff",
          format,
        };
      }
    }
  } else if (family === "diagnostics" && !url.search) {
    if (url.pathname === "/api/diagnostics") {
      if (method === "GET") {
        purpose = { by: "diagnostics" };
      } else if (method === "POST") {
        purpose = { by: "diagnostics_propose" };
      }
    } else {
      const match =
        /^\/api\/diagnostics\/([A-Za-z0-9-]{1,64})\/(approve|stop|download)$/.exec(
          url.pathname,
        );
      const digest = /^"([0-9a-f]{64})"$/.exec(etag ?? "");
      if (match && method === "POST" && (match[2] !== "approve" || digest)) {
        purpose = {
          by: "diagnostics_" + match[2],
          task: match[1],
          ...(match[2] === "approve" ? { digest: digest[1] } : {}),
        };
      }
    }
  }
  if (!purpose) {
    throw new Error("此表单动作没有对应的固定节点用途。");
  }
  const needsBody = ["source_candidate", "diagnostics_propose"].includes(
    purpose.by,
  );
  if (
    needsBody &&
    (typeof options.body !== "string" ||
      encoder.encode(options.body).length > 4 * 1024 * 1024)
  ) {
    throw new Error("完整节点正文超过原生容量或格式不合法。");
  }
  if (!needsBody && options.body !== undefined && options.body !== "") {
    throw new Error("此节点用途不接受额外正文。");
  }
  return { purpose, ...(needsBody ? { body: options.body } : {}) };
}

/**
 * 业务作用：把请求键永久绑定到原范围、节点启动和配置条件，重启后不能把原键用于新目标。
 * 参数说明：
 * - scope：明确的平台或工作区。
 * - target：完整原节点条件。
 * 返回：与服务器同域分隔和同规范数组编码的 SHA256 十六进制文本。
 */
export async function targetDigest(scope, target) {
  if (
    !targetValid(target) ||
    !(scope === "platform" || /^workspace\.[A-Za-z0-9_.-]{1,128}$/.test(scope))
  ) {
    throw new Error("节点范围或原条件不合法。");
  }
  const bytes = encoder.encode(
    "naway-node-console-http-target\0" +
      JSON.stringify([
        scope,
        target.node_id,
        target.boot_id,
        target.config_version,
      ]),
  );
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

/**
 * 业务作用：校验可跨入口核实的原键，只保留不含正文或凭据的有限身份。
 * 参数说明：
 * - key：本页生成或操作者明确粘贴的原请求键。
 * 返回：原键及目标摘要；不规范时间、全零随机数或超界时间拒绝。
 */
export function originalKey(key) {
  const match = typeof key === "string" && original.exec(key);
  if (
    !match ||
    /^0+$/.test(match[2]) ||
    BigInt(match[1]) > 18446744073709531615n
  ) {
    throw new Error("原请求键不完整或不合法。");
  }
  return { key, targetHash: match[3] };
}

/**
 * 业务作用：用服务器目录时刻和本页单调经过时间冻结一次受理窗口，不依赖浏览器墙钟。
 * 参数说明：
 * - serverTime：目录交付的精确服务器毫秒文本。
 * - elapsed：收到目录后到发起动作的单调经过毫秒，网络耗时不增加服务器时刻。
 * - targetHash：原完整条件摘要。
 * 返回：只生成一次的原键；过大时间或无随机熵时拒绝。
 */
export function newKey(serverTime, elapsed, targetHash) {
  if (
    typeof serverTime !== "string" ||
    !decimal.test(serverTime) ||
    !Number.isFinite(elapsed) ||
    elapsed < 0 ||
    elapsed > 6000 ||
    !/^[0-9a-f]{64}$/.test(targetHash)
  ) {
    throw new Error("目录时刻已失效，请重新读取。");
  }
  const issued = BigInt(serverTime) + BigInt(Math.floor(elapsed));
  const random = crypto.getRandomValues(new Uint8Array(16));
  const key =
    "node-console." +
    issued +
    "." +
    Array.from(random, (byte) => byte.toString(16).padStart(2, "0")).join("") +
    "." +
    targetHash;
  return originalKey(key).key;
}
