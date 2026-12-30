"""Report static RAM and individual Xtensa ENTRY frames from built YeeBox ELFs."""

import argparse
from pathlib import Path

from elftools.elf.elffile import ELFFile


ROOT = Path(__file__).resolve().parents[1]
BOARDS = ("esp32-4m", "s3-n16r8")
FUNCTIONS = (
    "wifi_task", "scheduler_task", "tunnel_task", "run_connection",
    "yb_parse_rule_result", "handshake_worker_task", "relay_task",
    "tunnel_client_probe_server", "diag_http", "system_ota_post",
)


def report(board):
    path = ROOT / f"build-{board}" / f"yb-{board}-p1.elf"
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if elf["e_machine"] != "EM_XTENSA" or not elf.little_endian:
            raise ValueError(f"{path} is not a little-endian Xtensa ELF")
        sizes = {s.name: s["sh_size"] for s in elf.iter_sections()}
        print(f"{board}  (bytes)")
        for section in (".dram0.data", ".dram0.bss", ".iram0.text", ".ext_ram.bss"):
            print(f"  {section:30} {sizes.get(section, 0):8}")
        print(f"  {'DRAM data + BSS':30} {sizes['.dram0.data'] + sizes['.dram0.bss']:8}")

        # Xtensa windowed ABI: ENTRY a1, imm12 * 8. An inlined function
        # or a different prologue has no independently measurable frame.
        frames = {}
        for symbol in elf.get_section_by_name(".symtab").iter_symbols():
            if symbol["st_info"]["type"] != "STT_FUNC":
                continue
            name = symbol.name.split("$")[0].split(".")[0]
            index = symbol["st_shndx"]
            if name not in FUNCTIONS or not isinstance(index, int):
                continue
            section = elf.get_section(index)
            stream.seek(section["sh_offset"] + symbol["st_value"] - section["sh_addr"])
            instruction = int.from_bytes(stream.read(3), "little")
            if (instruction & 0xFFF) == 0x136:
                frames[name] = max(frames.get(name, 0), (instruction >> 12) * 8)
        print("  Individual stack frames (not task peak usage)")
        for name in FUNCTIONS:
            print(f"  {name:30} {frames.get(name, 'n/a'):>8}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board", choices=BOARDS)
    args = parser.parse_args()
    for target in ([args.board] if args.board else BOARDS):
        report(target)
