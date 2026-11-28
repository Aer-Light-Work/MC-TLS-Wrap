"""
Minecraft协议处理模块

实现Minecraft Java Edition协议的底层编解码功能：
- VarInt 读写
- 字符串读写（长度前缀UTF-8）
- 完整数据包读写（长度前缀 + 包体）
- 握手包解析
- 踢出/状态/乒乓数据包构建
- peek_handshake: 不消费数据的握手包窥探

用于检测明文Minecraft连接并提示用户使用MC-TLS-Wrap。
"""

import json
import socket
import ssl
import struct
from typing import Optional, Tuple

from .utils import get_logger

logger = get_logger(__name__)


# ============================================
# VarInt 编解码
# ============================================

def read_varint(data: bytes, offset: int = 0) -> Tuple[int, int]:
    """
    从字节数据中读取一个VarInt

    Args:
        data: 包含VarInt的字节数据
        offset: 起始偏移量

    Returns:
        Tuple[int, int]: (解析出的整数值, 消耗的字节数)

    Raises:
        ValueError: 数据不完整或VarInt长度超过5字节
    """
    value = 0
    length = 0
    while True:
        if offset + length >= len(data):
            raise ValueError("数据不完整，无法读取VarInt")
        byte = data[offset + length]
        value |= (byte & 0x7F) << (length * 7)
        length += 1
        if length > 5:
            raise ValueError("VarInt长度超过5字节，数据可能已损坏")
        if (byte & 0x80) == 0:
            break
    return value, length


def write_varint(value: int) -> bytes:
    """
    将一个整数编码为VarInt

    Args:
        value: 要编码的整数（无符号）

    Returns:
        bytes: 编码后的VarInt字节序列
    """
    data = bytearray()
    while True:
        if value & 0xFFFFFF80 == 0:
            data.append(value)
            return bytes(data)
        data.append((value & 0x7F) | 0x80)
        value >>= 7


# ============================================
# Minecraft 字符串编解码（长度前缀UTF-8）
# ============================================

def read_string(data: bytes, offset: int = 0) -> Tuple[str, int]:
    """
    从字节数据中读取一个Minecraft字符串（VarInt长度前缀 + UTF-8内容）

    Args:
        data: 包含字符串的字节数据
        offset: 起始偏移量

    Returns:
        Tuple[str, int]: (解码后的字符串, 消耗的总字节数)

    Raises:
        ValueError: 数据不完整
        UnicodeDecodeError: UTF-8解码失败
    """
    length, consumed = read_varint(data, offset)
    str_start = offset + consumed
    str_end = str_start + length
    if str_end > len(data):
        raise ValueError(
            f"字符串数据不完整: 预期 {length} 字节, 实际剩余 "
            f"{len(data) - str_start} 字节"
        )
    return data[str_start:str_end].decode('utf-8'), consumed + length


def write_string(value: str) -> bytes:
    """
    将一个字符串编码为Minecraft字符串格式（VarInt长度前缀 + UTF-8内容）

    Args:
        value: 要编码的字符串

    Returns:
        bytes: 编码后的字节序列
    """
    encoded = value.encode('utf-8')
    return write_varint(len(encoded)) + encoded


# ============================================
# Minecraft 数据包读写
# ============================================

def read_packet(sock: socket.socket) -> bytes:
    """
    从套接字读取一个完整的Minecraft数据包（含长度前缀）

    先读取VarInt长度，再读取指定长度的包体数据。

    Args:
        sock: TCP套接字

    Returns:
        bytes: 数据包包体（包含包ID + 负载，不包含最外层的长度前缀）

    Raises:
        ConnectionError: 连接关闭或读取失败
        ValueError: VarInt解析失败
    """
    # 先读取长度前缀（VarInt）
    varint_buf = bytearray()
    while True:
        try:
            byte = sock.recv(1)
        except OSError as e:
            raise ConnectionError(f"读取数据包长度时连接错误: {e}")
        if not byte:
            if varint_buf:
                raise ConnectionError("连接在读取数据包长度时关闭")
            raise ConnectionError("连接已关闭")
        varint_buf.append(byte[0])
        if (byte[0] & 0x80) == 0:
            break

    packet_length, _ = read_varint(bytes(varint_buf))

    # 然后读取包体
    data = b''
    while len(data) < packet_length:
        try:
            chunk = sock.recv(packet_length - len(data))
        except OSError as e:
            raise ConnectionError(f"读取数据包体时连接错误: {e}")
        if not chunk:
            raise ConnectionError(
                f"连接在读取数据包体时关闭（已读 {len(data)}/{packet_length} 字节）"
            )
        data += chunk

    return data


def peek_handshake(sock: socket.socket) -> Optional[Tuple["HandshakeInfo", int]]:
    """
    不消费数据的前提下，窥探 SSL/TLS 流中的第一个 Minecraft 握手包，
    返回 (HandshakeInfo, total_packet_size)。

    使用 recv(MSG_PEEK) 读取数据但不从缓冲区移除。

    Args:
        sock: 已完成 TLS 握手的 SSL 套接字。

    Returns:
        Optional[Tuple[HandshakeInfo, int]]:
            (握手信息, 数据包完整长度含长度前缀) 或 None。
    """
    try:
        # 第一步: peek 获取长度前缀（VarInt 最多 5 字节）
        header = b''
        for _ in range(5):
            peek_data = sock.recv(len(header) + 1, socket.MSG_PEEK)
            if len(peek_data) <= len(header):
                return None
            new_byte = peek_data[-1]
            header += bytes([new_byte])
            if (new_byte & 0x80) == 0:
                break
        else:
            return None  # 5 字节仍未结束，非法 VarInt

        packet_length, _ = read_varint(header)
        total_size = len(header) + packet_length

        # 第二步: peek 完整的包（长度前缀 + 包体）
        full_peek = sock.recv(total_size, socket.MSG_PEEK)
        if len(full_peek) < total_size:
            return None

        # 解析包体（去除长度前缀）
        body = full_peek[len(header):]
        handshake = parse_handshake(body)
        return (handshake, total_size) if handshake else None

    except (ConnectionError, OSError, ValueError, ssl.SSLError) as e:
        logger.debug(f"窥探握手包失败: {e}")
        return None


def send_packet(sock: socket.socket, packet_id: int, payload: bytes) -> None:
    """
    通过套接字发送一个完整的Minecraft数据包

    自动添加长度前缀和包ID。

    Args:
        sock: TCP套接字
        packet_id: 数据包包ID（VarInt）
        payload: 包负载数据（不包含包ID）

    Raises:
        OSError: 发送失败
    """
    body = write_varint(packet_id) + payload
    sock.sendall(write_varint(len(body)) + body)


# ============================================
# 握手包解析
# ============================================

# 握手包（packet ID = 0x00，在 HANDSHAKE 状态）:
#   VarInt: protocol_version
#   String: server_address
#   Unsigned Short: server_port
#   VarInt: next_state (1=STATUS, 2=LOGIN)

HANDSHAKE_PACKET_ID = 0x00
NEXT_STATE_STATUS = 1
NEXT_STATE_LOGIN = 2


class HandshakeInfo:
    """存储Minecraft握手包解析结果"""

    def __init__(self, protocol_version: int, server_address: str,
                 server_port: int, next_state: int):
        self.protocol_version = protocol_version
        self.server_address = server_address
        self.server_port = server_port
        self.next_state = next_state

    def is_status(self) -> bool:
        """是否为状态查询（服务器列表Ping）"""
        return self.next_state == NEXT_STATE_STATUS

    def is_login(self) -> bool:
        """是否为登录请求"""
        return self.next_state == NEXT_STATE_LOGIN


def parse_handshake(packet_data: bytes) -> Optional[HandshakeInfo]:
    """
    解析Minecraft握手数据包

    Args:
        packet_data: 数据包体（已去除最外层长度前缀，包含包ID + 负载）

    Returns:
        Optional[HandshakeInfo]: 解析成功返回握手信息，否则返回None
    """
    try:
        # 读取包ID
        packet_id, offset = read_varint(packet_data, 0)
        if packet_id != HANDSHAKE_PACKET_ID:
            logger.debug(f"非握手包，包ID: 0x{packet_id:02X}")
            return None

        # 读取 protocol_version
        protocol_version, consumed = read_varint(packet_data, offset)
        offset += consumed

        # 读取 server_address
        server_address, consumed = read_string(packet_data, offset)
        offset += consumed

        # 读取 server_port（unsigned short, 2字节大端）
        if offset + 2 > len(packet_data):
            logger.debug("握手包数据不完整: 缺少端口字段")
            return None
        server_port = struct.unpack('>H', packet_data[offset:offset + 2])[0]
        offset += 2

        # 读取 next_state
        next_state, _ = read_varint(packet_data, offset)

        return HandshakeInfo(
            protocol_version=protocol_version,
            server_address=server_address,
            server_port=server_port,
            next_state=next_state,
        )

    except (ValueError, UnicodeDecodeError, struct.error) as e:
        logger.debug(f"解析握手包失败: {e}")
        return None


# ============================================
# 踢出数据包（Login Disconnect）
# ============================================

# Login Disconnect（state=LOGIN, packet ID = 0x00）:
#   String: JSON聊天组件

LOGIN_DISCONNECT_PACKET_ID = 0x00

# Login Start（state=LOGIN, packet ID = 0x00）:
#   String: username
#   (Protocol 755+: 添加了 UUID 和属性列表，但为兼容性仅解析 username)

LOGIN_START_PACKET_ID = 0x00

KICK_MESSAGE_TEMPLATE = (
    "§c{server_name}\n"
    "§7此服务器需要 MC-TLS-Wrap 加密连接\n"
    "§ePlease use MC-TLS-Wrap client to connect"
)


class LoginStartInfo:
    """存储 Minecraft Login Start 包解析结果"""

    def __init__(self, username: str):
        self.username = username

    def __repr__(self) -> str:
        return f"LoginStartInfo(username={self.username!r})"


def parse_login_start(packet_data: bytes) -> Optional[LoginStartInfo]:
    """
    解析 Minecraft Login Start 数据包 (state=LOGIN, packet ID = 0x00)。

    Login Start 格式:
      VarInt: packet_id (0x00)
      String: username

    注意: 从 Minecraft 1.19+ (Protocol 755+)，Login Start 包新增了
    UUID 和属性列表字段，但为兼容性，我们在此只解析 username。

    Args:
        packet_data: 数据包体（已去除最外层长度前缀，包含包ID + 负载）。

    Returns:
        Optional[LoginStartInfo]: 解析成功返回登录信息，否则返回 None。
    """
    try:
        packet_id, offset = read_varint(packet_data, 0)
        if packet_id != LOGIN_START_PACKET_ID:
            logger.debug(f"非 Login Start 包，包ID: 0x{packet_id:02X}")
            return None

        username, _ = read_string(packet_data, offset)
        return LoginStartInfo(username=username)

    except (ValueError, UnicodeDecodeError) as e:
        logger.debug(f"解析 Login Start 包失败: {e}")
        return None


def send_kick(sock: socket.socket, server_name: str = "Minecraft Server") -> None:
    """
    发送登录踢出数据包（Login Disconnect）并关闭连接

    Args:
        sock: TCP套接字
        server_name: 服务器名称
    """
    message = KICK_MESSAGE_TEMPLATE.format(server_name=server_name)
    # 用 json.dumps 自动处理转义（换行→\\n、引号→\\" 等）
    chat_component = {"text": message}
    chat_json = json.dumps(chat_component, ensure_ascii=False)

    send_packet(sock, LOGIN_DISCONNECT_PACKET_ID, write_string(chat_json))
    logger.info("已发送踢出提示至明文连接")


# ============================================
# 服务器列表Ping（Status/Ping）
# ============================================

# Status Response（state=STATUS, packet ID = 0x00）:
#   String: JSON状态信息
#
# Ping Response（state=STATUS, packet ID = 0x01）:
#   Long (8 bytes): 与Ping请求相同的payload

STATUS_RESPONSE_PACKET_ID = 0x00
PING_RESPONSE_PACKET_ID = 0x01
STATUS_REQUEST_PACKET_ID = 0x00
PING_REQUEST_PACKET_ID = 0x01

def _make_status_json(server_name: str) -> str:
    """构造状态查询响应的 JSON 字符串"""
    component = {
        "version": {"name": "MC-TLS-Wrap Required", "protocol": -1},
        "players": {"max": 0, "online": 0},
        "description": {
            "text": (
                f"§4● §c{server_name}\n"
                f"§7此服务器需要 MC-TLS-Wrap 加密连接\n"
                f"Please use MC-TLS-Wrap client to connect§4 ●"
            )
        },
    }
    return json.dumps(component, ensure_ascii=False)


def handle_status_ping(sock: socket.socket, server_name: str = "Minecraft Server") -> None:
    """
    处理完整的Status/Ping流程

    客户端在发送握手包（next_state=1）后：
    1. 发送 Status Request (0x00) → 我们回复 Status Response (0x00) 含JSON
    2. 发送 Ping (0x01) 含8字节负载 → 我们回复 Pong (0x01) 相同负载

    Args:
        sock: TCP套接字
        server_name: 服务器名称
    """
    try:
        # Step 1: 读取 Status Request
        request_data = read_packet(sock)
        request_id, _ = read_varint(request_data, 0)

        if request_id != STATUS_REQUEST_PACKET_ID:
            logger.debug(f"预期Status Request (0x00)，收到 0x{request_id:02X}")
            return

        # 发送 Status Response
        status_json = _make_status_json(server_name)
        send_packet(sock, STATUS_RESPONSE_PACKET_ID, write_string(status_json))
        logger.info("已发送状态响应至明文连接")

        # Step 2: 读取 Ping
        ping_data = read_packet(sock)
        ping_id, _ = read_varint(ping_data, 0)

        if ping_id != PING_REQUEST_PACKET_ID:
            logger.debug(f"预期Ping Request (0x01)，收到 0x{ping_id:02X}")
            return

        # 解析Ping Payload并回复
        payload_offset = len(write_varint(ping_id))
        ping_payload = ping_data[payload_offset:]
        if len(ping_payload) >= 8:
            send_packet(sock, PING_RESPONSE_PACKET_ID, ping_payload[:8])
            logger.info("已发送Pong响应至明文连接")
        else:
            logger.debug(f"Ping请求负载不足8字节: {len(ping_payload)}")

    except (ConnectionError, OSError, ValueError) as e:
        logger.debug(f"Status/Ping处理中断: {e}")
    finally:
        try:
            sock.close()
        except OSError:
            pass
