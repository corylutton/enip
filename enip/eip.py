""" Ethernet/IP """
import socket
import struct
from collections import namedtuple

# Ethernet IP
EIP_VERSION = 0x01

# Ethernet IP command codes
EIP_NOP = 0x00
EIP_LIST_SERVICES = 0x04
EIP_LIST_IDENTITY = 0x63
EIP_LIST_INTERFACES = 0x64
EIP_REGISTER_SESSION = 0x65
EIP_UNREGISTER_SESSION = 0x66
EIP_SEND_RR_DATA = 0x6F
EIP_SEND_UNIT_DATA = 0x70
EIP_INDICATE_STATUS = 0x72
EIP_CANCEL = 0x73

# Ethernet IP status codes
EIP_SUCCESS = 0x00
EIP_INVALID_CMD = 0x01
EIP_NO_RESOURCES = 0x02
EIP_INCORRECT_DATA = 0x03
EIP_INVALID_SESSION = 0x64
EIP_INVALID_LENGTH = 0x65
EIP_UNSUPPORTED_PROTOCOL = 0x69

# Ethernet IP Common Packet Format Item ID Numbers
EIP_NULL = 0x00
EIP_UNCONNECTED = 0xB2
# Note: CPF requires minimum 2 items be sent each time

# Ethernet IP Encapsulation Frame:
EIP_FORMAT = "<HHIIQI"
EIP_Frame = namedtuple(
    "EIP_Frame", "command, session, status, context, options"
)


class EIP_Client:
    """ Ethernet IP Client """

    def __init__(self, host, port=44818):
        """ Initialize """
        self.conn = socket.create_connection((host, port), timeout=5)
        self.session = 0

    def _send(self, eip_frame, payload=b"", reply=True):
        """ Send a message and wait for a reply. """
        self.conn.send(eip_encode_request(eip_frame, payload))
        if reply:
            return eip_decode_response(self.conn.recv(4096))

    def cancel(self):
        """ Cancel """
        eip_frame = EIP_Frame(EIP_CANCEL, self.session, 0, 0, 0)
        self._send(eip_frame, reply=False)

    def indicate_status(self):
        """ Indicate status """
        eip_frame = EIP_Frame(EIP_INDICATE_STATUS, self.session, 0, 0, 0)
        self._send(eip_frame, reply=False)

    def list_identity(self):
        """ List identity """
        eip_frame = EIP_Frame(EIP_LIST_IDENTITY, self.session, 0, 0, 0)
        frame, payload = self._send(eip_frame)

        if frame.status != EIP_SUCCESS:
            raise EIP_Error(frame.status, "List Identity failed")

        return payload

    def list_interfaces(self):
        """ List interfaces """
        eip_frame = EIP_Frame(EIP_LIST_INTERFACES, self.session, 0, 0, 0)
        frame, payload = self._send(eip_frame)

        if frame.status != EIP_SUCCESS:
            raise EIP_Error(frame.status, "List Interfaces failed")

        return payload

    def list_services(self):
        """ List services """
        eip_frame = EIP_Frame(EIP_LIST_SERVICES, self.session, 0, 0, 0)
        frame, payload = self._send(eip_frame)

        if frame.status != EIP_SUCCESS:
            raise EIP_Error(frame.status, "List Services failed")

        return payload

    def nop(self):
        """ NOP """
        eip_frame = EIP_Frame(EIP_NOP, self.session, 0, 0, 0)
        self._send(eip_frame, reply=False)

    def register(self):
        """ Register Session """
        cmd_data = struct.pack("<2H", EIP_VERSION, 0)
        eip_frame = EIP_Frame(EIP_REGISTER_SESSION, self.session, 0, 0, 0)
        frame, payload = self._send(eip_frame, cmd_data)

        if frame.status != EIP_SUCCESS:
            raise EIP_Error(frame.status, "Register failed")

        self.session = frame.session

    def send_rr_data(self, byte_data):
        """ Send Request/Reply data """
        cmd_data = struct.pack(
            "<I6Hs",
            0,
            0,
            2,
            EIP_NULL,
            0,
            EIP_UNCONNECTED,
            len(byte_data),
            byte_data,
        )
        eip_frame = EIP_Frame(EIP_SEND_RR_DATA, self.session, 0, 0, 0)
        frame, payload = self._send(eip_frame, cmd_data)
        if frame.status != EIP_SUCCESS:
            raise EIP_Error(frame.status, "SendRRData failed")

        return payload[16:]

    def send_unit_data(self, byte_data):
        """ Send Unit data """
        cmd_data = struct.pack(
            "<I6Hs",
            0,
            0,
            2,
            EIP_NULL,
            0,
            EIP_UNCONNECTED,
            len(byte_data),
            byte_data,
        )
        eip_frame = EIP_Frame(EIP_SEND_RR_DATA, self.session, 0, 0, 0)
        self._send(eip_frame, cmd_data, reply=False)

    def unregister(self):
        """ Unregister Session """
        eip_frame = EIP_Frame(EIP_UNREGISTER_SESSION, self.session, 0, 0, 0)
        self._send(eip_frame, reply=False)


class EIP_Error(Exception):
    """ An Ethernet IP exception """

    def __init__(self, status, msg=""):
        """ Init """
        messages = {
            EIP_INVALID_CMD: "Invalid Command",
            EIP_NO_RESOURCES: "No Resources",
            EIP_INCORRECT_DATA: "Incorrect Data",
            EIP_INVALID_SESSION: "Invalid Session",
            EIP_INVALID_LENGTH: "Invalid Length",
            EIP_UNSUPPORTED_PROTOCOL: "Unsupported Protocol",
        }
        msg = "{}: {}".format(messages.get(status, "Unknown Status"), msg)
        super(EIP_Error, self).__init__(msg)


def eip_encode_request(eip_frame, payload=b""):
    """ Encode an Ethernet/IP request """
    frame = struct.pack(
        EIP_FORMAT,
        eip_frame.command,
        len(payload),
        eip_frame.session,
        eip_frame.status,
        eip_frame.context,
        eip_frame.options,
    )

    return frame + payload


def eip_decode_response(data):
    """ Decode an Ethernet/IP response """
    frame, payload = data[:24], data[24:]
    command, _, session, status, context, options = struct.unpack(
        EIP_FORMAT, frame
    )

    return EIP_Frame(command, session, status, context, options), payload
