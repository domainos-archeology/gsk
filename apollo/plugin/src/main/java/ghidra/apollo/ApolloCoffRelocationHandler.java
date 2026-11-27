package ghidra.apollo;

import java.lang.reflect.Field;

import ghidra.app.util.bin.format.RelocationException;
import ghidra.app.util.bin.format.coff.CoffFileHeader;
import ghidra.app.util.bin.format.coff.CoffMachineType;
import ghidra.app.util.bin.format.coff.CoffRelocation;
import ghidra.app.util.bin.format.coff.CoffSymbol;
import ghidra.app.util.bin.format.coff.relocation.CoffRelocationContext;
import ghidra.app.util.bin.format.coff.relocation.CoffRelocationHandler;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.RelocationResult;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.program.model.symbol.Symbol;

/**
 * Relocations of Apollo m68k COFF files (magic 0x197): type 6, a 32-bit absolute address.
 *
 * The field already holds the address as the linker computed it: the symbol's link-time
 * value plus the offset. Placing the symbol at a load address therefore moves the field by
 * the difference, field + (load address - link-time value). An executable is loaded at the
 * addresses it was linked for, so its defined symbols do not move and the field is left as
 * the file has it; an undefined symbol (the transfer vector's externals, link-time value 0)
 * gets the address of its EXTERNAL stub.
 *
 * The handler used to store symbol address + field, which counted the symbol twice and put
 * every relocated non-zero word of a linked executable off by the symbol's address
 * (docs/apollo-coff-relocations in the ghidra-skill repository).
 */
public class ApolloCoffRelocationHandler implements CoffRelocationHandler {
	public final static short RELTYPE = 0x06;

	@Override
	public boolean canRelocate(CoffFileHeader fileHeader) {
		return fileHeader.getMachine() == CoffMachineType.IMAGE_FILE_MACHINE_APOLLO;
	}

	@Override
	public RelocationResult relocate(Address address, CoffRelocation relocation,
			CoffRelocationContext relocationContext)
			throws MemoryAccessException, RelocationException {
		if (relocation.getType() != RELTYPE) {
			throw new RelocationException("Unknown relocation type " + relocation.getType());
		}
		Memory memory = relocationContext.getProgram().getMemory();
		Symbol symbol = relocationContext.getSymbol(relocation);
		long load = symbol.getAddress().getOffset();
		long link = linkTimeValue(relocationContext, relocation, symbol, memory);

		int field = memory.getInt(address);
		memory.setInt(address, (int) (field + (load - link)));
		return new RelocationResult(Status.APPLIED, 4);
	}

	/**
	 * The symbol's value in the COFF symbol table: where the linker had it. Read through the
	 * context's file header, which CoffRelocationContext does not expose; if that is not
	 * possible, a symbol in the EXTERNAL block is taken as undefined (0) and any other as
	 * linked where it is loaded, which is what Ghidra's COFF loader does for an executable.
	 */
	private static long linkTimeValue(CoffRelocationContext context, CoffRelocation relocation,
			Symbol symbol, Memory memory) {
		CoffFileHeader header = header(context);
		if (header != null) {
			CoffSymbol coff = header.getSymbolAtIndex(relocation.getSymbolIndex());
			if (coff != null) {
				return coff.getSectionNumber() == 0 ? 0 : coff.getValue();
			}
		}
		MemoryBlock block = memory.getBlock(symbol.getAddress());
		if (block == null || MemoryBlock.EXTERNAL_BLOCK_NAME.equals(block.getName())) {
			return 0;
		}
		return symbol.getAddress().getOffset();
	}

	private static Field headerField;

	private static synchronized CoffFileHeader header(CoffRelocationContext context) {
		try {
			if (headerField == null) {
				headerField = CoffRelocationContext.class.getDeclaredField("header");
				headerField.setAccessible(true);
			}
			return (CoffFileHeader) headerField.get(context);
		}
		catch (ReflectiveOperationException | RuntimeException e) {
			return null;
		}
	}
}
