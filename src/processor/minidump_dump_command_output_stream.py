#!/usr/bin/env python3

# Copyright 2025 Google LLC
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are
# met:
#
#     * Redistributions of source code must retain the above copyright
# notice, this list of conditions and the following disclaimer.
#     * Redistributions in binary form must reproduce the above
# copyright notice, this list of conditions and the following disclaimer
# in the documentation and/or other materials provided with the
# distribution.
#     * Neither the name of Google LLC nor the names of its
# contributors may be used to endorse or promote products derived from
# this software without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
# LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
# A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
# OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
# LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
# DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
# THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

# pyright: strict

# Decodes command output streams as written by
# https://chromium-review.googlesource.com/c/6788541.

import argparse
import collections.abc
import os
import pathlib
import struct
import sys
import typing
import zlib


class FormatError(Exception):
    pass


def _dict_add(d: dict[typing.Any, typing.Any], k: typing.Any,
              v: typing.Any) -> None:
    if k in d:
        raise KeyError(k)
    d[k] = v


def _struct_read_unpack(format: str,
                        file: typing.BinaryIO) -> tuple[typing.Any, ...]:
    s = struct.Struct(format)
    data = file.read(s.size)
    return s.unpack(data)


def _read_until_space(file: typing.BinaryIO) -> bytes:
    data = b''
    while True:
        c = file.read(1)
        if c == b' ':
            return data
        data += c


def _pathlike_to_path(path: os.PathLike[str]) -> pathlib.Path:
    return path if isinstance(path, pathlib.Path) else pathlib.Path(path)


def _path_name_append(path: pathlib.Path, append: str) -> pathlib.Path:
    return path.with_name(path.name + append)


# Like shlex.quote, but works on bytes, and correctly escapes backslashes.
def _sh_quote_bytes(b: bytes) -> bytes:
    if b.isascii() and not b.translate(None,
                                       delete=(b'%+,-./0123456789:=@'
                                               b'ABCDEFGHIJKLMNOPQRSTUVWXYZ_'
                                               b'abcdefghijklmnopqrstuvwxyz')):
        return b
    return (b"'" +
            b.replace(b'\\', b'\\\\').replace(b"'", b"'" + b'"\'"' + b"'") +
            b"'")


def _process_command_output_stream(
    minidump_file: typing.BinaryIO, rva: int, data_size: int
) -> collections.abc.Sequence[tuple[collections.abc.Sequence[bytes], int | None,
                                    bytes | None]]:
    minidump_file.seek(rva)
    commands: list[tuple[collections.abc.Sequence[bytes], int | None,
                         bytes | None]] = []
    command_count = int(_read_until_space(minidump_file))
    for _ in range(command_count):
        arg_count = int(_read_until_space(minidump_file))
        args: list[bytes] = []
        for _ in range(arg_count):
            arg_size = int(_read_until_space(minidump_file))
            args.append(minidump_file.read(arg_size))
        encoded_exit_status = _read_until_space(minidump_file)
        exit_status = None if encoded_exit_status == b'x' else int(
            encoded_exit_status)
        encoded_output_format = int(_read_until_space(minidump_file))
        encoded_output_size = int(_read_until_space(minidump_file))
        encoded_output = minidump_file.read(encoded_output_size)
        if encoded_output_format == 0:
            decoded_output = encoded_output
        elif encoded_output_format == 1:
            decoded_output = zlib.decompress(encoded_output)
        else:
            raise FormatError('encoded_output_format', encoded_output_format)
        output = (None if exit_status is None and len(decoded_output) == 0 else
                  decoded_output)
        commands.append((args, exit_status, output))
    return commands


def process(minidump_path: os.PathLike[str],
            *,
            output_dir: os.PathLike[str] | None = None) -> None:
    _COMMAND_OUTPUT_STREAM_TYPE = 0x4b6b0005

    minidump_path = _pathlike_to_path(minidump_path)
    output_dir = _pathlike_to_path(
        output_dir) if output_dir is not None else None
    assert isinstance(minidump_path, pathlib.Path)
    with open(minidump_path, 'rb') as minidump_file:
        (signature, version, number_of_streams,
         stream_directory_rva) = _struct_read_unpack('<3IL', minidump_file)
        if signature != 0x504d444d:
            raise FormatError('signature', signature, 0x504d444d)
        if version != 42899:
            raise FormatError('version', version, 42899)
        minidump_file.seek(stream_directory_rva)
        stream_directory: dict[int, tuple[int, int]] = {}
        for _ in range(number_of_streams):
            (stream_type, data_size,
             rva) = _struct_read_unpack('<2IL', minidump_file)
            _dict_add(stream_directory, stream_type, (rva, data_size))

        commands = _process_command_output_stream(
            minidump_file, *stream_directory[_COMMAND_OUTPUT_STREAM_TYPE])
        for index, (args, exit_status, output) in enumerate(commands):
            output_file_path_base = _path_name_append(
                (output_dir.joinpath(minidump_path.name)
                 if output_dir is not None else minidump_path),
                f'.{_COMMAND_OUTPUT_STREAM_TYPE:08x}.{index}')
            print(exit_status if exit_status is not None else 'x',
                  output_file_path_base)

            with open(_path_name_append(output_file_path_base, '.args'),
                      'wb') as args_file:
                args_file.write(
                    b' '.join(tuple(_sh_quote_bytes(arg) for arg in args)) +
                    b'\n')

            if output is not None:
                with open(_path_name_append(output_file_path_base, '.output'),
                          'wb') as output_file:
                    output_file.write(output)


def main(args: collections.abc.Sequence[str]) -> int | None:
    parser = argparse.ArgumentParser(
        description='Extract command output streams from minidumps.')
    parser.add_argument('--output-dir',
                        help='directory for output (default: same as minidump)')
    parser.add_argument(
        'minidump',
        nargs='+',
        help='path to a minidump containing a command output stream')
    parsed = parser.parse_args(args)

    for minidump_path in parsed.minidump:
        process(minidump_path, output_dir=parsed.output_dir)

    return None


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
