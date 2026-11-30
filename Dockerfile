# teleagent-keepalive-plus — TeleAgent 多账号保活/积分/电源管理控制台 + OpenAI 兼容 API 反代
# 鉴权用面板「多账号」登录（各账号 JWT 落盘 data/accounts/<id>/ 并自动续期）
# 基础镜像走 DaoCloud 公共加速（docker.io/library/node 的国内缓存），
# 构建机拉不到 Docker Hub 时无需改任何配置；若想强制回官方源，
# 构建时传 --build-arg NODE_IMAGE=node:20-alpine 即可。
ARG NODE_IMAGE=docker.m.daocloud.io/library/node:20-alpine
FROM ${NODE_IMAGE}

# 时区：装 tzdata 并设 TZ，保证日志/定时任务（领取时间、重启计划）按北京时间走
RUN apk add --no-cache tzdata
ENV TZ=Asia/Shanghai

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --registry=https://registry.npmmirror.com && npm cache clean --force
COPY server.js ./
COPY cli.js ./
COPY lib ./lib
COPY public ./public

ENV PORT=8590
# 容器内监听全部网卡，宿主机 docker port 映射才能访问（裸 node 直跑默认 127.0.0.1）
ENV TA_HOST=0.0.0.0
EXPOSE 8590
VOLUME ["/app/data"]

CMD ["node", "server.js"]