/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package svd.task;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.InvalidDataTypeException;
import ghidra.program.model.data.ProgramBasedDataTypeManager;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnionDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.Task;
import ghidra.util.task.TaskMonitor;
import io.svdparser.SvdAccess;
import io.svdparser.SvdAddressBlock;
import io.svdparser.SvdDevice;
import io.svdparser.SvdField;
import io.svdparser.SvdPeripheral;
import io.svdparser.SvdRegister;

public class SvdDataTypesCreateTask extends Task {
	private Program mProgram;
	private SymbolTable mSymTable;
	private AddressSpace mAddrSpace;
	private SvdDevice mSvdDevice;

	public SvdDataTypesCreateTask(Program program, SvdDevice svdDevice) {
		super("Create SVD Symbols and Data Types", true, false, true, true);
		mProgram = program;
		mAddrSpace = mProgram.getAddressFactory().getDefaultAddressSpace();
		mSymTable = program.getSymbolTable();
		mSvdDevice = svdDevice;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		// Create a namespace for peripheral info...
		Namespace namespace = getOrCreateNamespace("Peripherals");

		for (SvdPeripheral periph : mSvdDevice.getPeripherals()) {
			monitor.setMessage("Processing symbols and data types for " + periph.getName() + "...");
			monitor.checkCancelled();
			processPeripheral(monitor, namespace, periph);
		}
	}

	private Namespace getOrCreateNamespace(String name) {
		Namespace namespace = mSymTable.getNamespace(name, null);
		if (namespace != null)
			return namespace;

		int transactionId = mProgram.startTransaction("SVD " + name + " namespace creation");
		boolean ok = false;
		try {
			namespace = mSymTable.createNameSpace(null, name, SourceType.IMPORTED);
			ok = true;
		} catch (DuplicateNameException | InvalidInputException e) {
			// TODO Auto-generated catch block
			e.printStackTrace();
		}
		mProgram.endTransaction(transactionId, ok);
		return namespace;
	}

	private void processPeripheral(TaskMonitor monitor, Namespace namespace, SvdPeripheral periph)
			throws CancelledException {
		monitor.checkCancelled();
		createPeripheralSymbol(namespace, periph);

		for (SvdAddressBlock block : periph.getAddressBlocks()) {
			monitor.checkCancelled();
			processPeripheralAddressBlock(monitor, namespace, periph, block);
		}
	}

	void createPeripheralSymbol(Namespace namespace, SvdPeripheral periph) {
		for (Map.Entry<String, Long> label : getPeripheralLabels(periph).entrySet()) {
			String name = label.getKey();
			Address addr = mAddrSpace.getAddress(label.getValue().longValue());

			int transactionId = mProgram.startTransaction("Creating symbol for " + name);
			boolean ok = false;
			try {
				mSymTable.createLabel(addr, name, namespace, SourceType.IMPORTED);
				ok = true;
			} catch (InvalidInputException e) {
				// TODO Auto-generated catch block
				e.printStackTrace();
			}
			mProgram.endTransaction(transactionId, ok);
		}
	}

	/**
	 * Labels of a peripheral, mapped to their address. Labels go at the start of
	 * each address block, which is the base address plus the block offset, since
	 * that is where the block structure and memory block are placed. A peripheral
	 * with a single block, or none, is labelled with its own name. When there are
	 * several blocks the usage is added to tell them apart.
	 */
	static Map<String, Long> getPeripheralLabels(SvdPeripheral periph) {
		Map<String, Long> labels = new LinkedHashMap<>();
		String name = periph.getName();
		long baseAddr = periph.getBaseAddr().longValue();
		List<SvdAddressBlock> blocks = periph.getAddressBlocks();

		if (blocks.isEmpty()) {
			labels.put(name, baseAddr);
		} else if (blocks.size() == 1) {
			labels.put(name, baseAddr + blocks.get(0).getOffset().longValue());
		} else {
			for (int i = 0; i < blocks.size(); i++) {
				SvdAddressBlock block = blocks.get(i);
				String usage = block.getUsage();
				String label = name + "_" + (usage == null || usage.isEmpty() ? "block" + i : usage);
				// Blocks may share the same usage, labels must be unique...
				if (labels.containsKey(label))
					label += "_" + i;
				labels.put(label, baseAddr + block.getOffset().longValue());
			}
		}
		return labels;
	}

	private void processPeripheralAddressBlock(TaskMonitor monitor, Namespace namespace, SvdPeripheral periph,
			SvdAddressBlock block) throws CancelledException {
		monitor.checkCancelled();
		StructureDataType dataType = createPeripheralBlockDataType(periph, block);
		monitor.checkCancelled();
		commitPeripheralBlockDataType(dataType);
		monitor.checkCancelled();
		createListingBlockData(dataType, periph, block);
	}

	static StructureDataType createPeripheralBlockDataType(SvdPeripheral periph, SvdAddressBlock block) {
		String struct_name = getPeriphBlockDataTypeName(periph, block);
		CategoryPath path = new CategoryPath("/" + periph.getName());
		long blockOffset = block.getOffset().longValue();
		long blockSize = block.getSize().longValue();
		StructureDataType struct = new StructureDataType(path, struct_name, (int) blockSize);

		// Register offsets are relative to the peripheral base address, but the
		// structure starts at the beginning of the address block, which is placed at
		// base address + block offset. Registers of other address blocks are not ours.
		List<SvdRegister> registers = new ArrayList<>();
		for (SvdRegister reg : periph.getRegisters()) {
			long offset = reg.getOffset() - blockOffset;
			int length = reg.getSize() / 8;
			if (offset < 0 || offset >= blockSize || length <= 0)
				continue;
			if (offset + length > blockSize) {
				Msg.warn(SvdDataTypesCreateTask.class, "Skipping register " + periph.getName() + "." + reg.getName()
						+ ": it runs past the end of the address block " + struct_name + ".");
				continue;
			}
			registers.add(reg);
		}

		// SVD files may declare registers in any order and several registers may
		// share bytes (alternate views, read and write pairs, narrower aliases...).
		// Sort them so that registers sharing bytes end up next to each other, with
		// the preferred view of each group first...
		registers.sort(Comparator.comparingInt(SvdRegister::getOffset)
				.thenComparing(Comparator.comparingInt(SvdRegister::getSize).reversed())
				.thenComparingInt(reg -> reg.getAccess() == SvdAccess.READ_WRITE ? 0 : 1));

		// A structure holds a single component per byte, so every group of
		// registers sharing bytes is placed as one component...
		int i = 0;
		while (i < registers.size()) {
			List<SvdRegister> group = new ArrayList<>();
			long groupEnd = registers.get(i).getOffset();
			do {
				SvdRegister reg = registers.get(i++);
				group.add(reg);
				groupEnd = Math.max(groupEnd, reg.getOffset() + reg.getSize() / 8);
			} while (i < registers.size() && registers.get(i).getOffset() < groupEnd);
			placeRegisterGroup(struct, periph, group, (int) blockOffset);
		}
		return struct;
	}

	private static void placeRegisterGroup(StructureDataType struct, SvdPeripheral periph, List<SvdRegister> group,
			int blockOffset) {
		SvdRegister first = group.get(0);
		// Position of the group in the structure, relative to the start of the block...
		int offset = first.getOffset() - blockOffset;

		// The usual case, a register that shares no bytes...
		if (group.size() == 1) {
			struct.replaceAtOffset(offset, createRegisterDataType(periph, first), first.getSize() / 8,
					first.getName(), first.getDescription());
			return;
		}

		// Registers that cover the same bytes and have no fields are the same data
		// type, a union would add nothing. Keep one and mention the others...
		if (isSameLayoutGroup(group)) {
			StringBuilder comment = new StringBuilder();
			if (first.getDescription() != null)
				comment.append(first.getDescription()).append("\n");
			comment.append("Shared with");
			for (SvdRegister reg : group.subList(1, group.size()))
				comment.append(" ").append(reg.getName());
			struct.replaceAtOffset(offset, createRegisterDataType(periph, first), first.getSize() / 8,
					first.getName(), comment.toString());
			return;
		}

		// Otherwise, a union with a member per register keeps all of them...
		CategoryPath path = new CategoryPath("/" + periph.getName());
		UnionDataType union = new UnionDataType(path, first.getName() + "_union_t");
		for (SvdRegister reg : group) {
			DataType dataType = createRegisterDataType(periph, reg);
			int padding = reg.getOffset() - first.getOffset();
			if (padding > 0) {
				// Union members start at offset 0, wrap registers that start later in a
				// structure to keep them at their offset...
				StructureDataType wrapper = new StructureDataType(path, reg.getName() + "_view_t",
						padding + reg.getSize() / 8);
				wrapper.replaceAtOffset(padding, dataType, reg.getSize() / 8, reg.getName(), reg.getDescription());
				dataType = wrapper;
			}
			union.add(dataType, dataType.getLength(), reg.getName(), reg.getDescription());
		}
		struct.replaceAtOffset(offset, union, union.getLength(), first.getName(), first.getDescription());
	}

	private static boolean isSameLayoutGroup(List<SvdRegister> group) {
		SvdRegister first = group.get(0);
		for (SvdRegister reg : group) {
			if (!reg.getOffset().equals(first.getOffset()) || !reg.getSize().equals(first.getSize()))
				return false;
			if (reg.getFields() != null && !reg.getFields().isEmpty())
				return false;
		}
		return true;
	}

	private static DataType createRegisterDataType(SvdPeripheral periph, SvdRegister reg) {
		List<SvdField> fields = reg.getFields();

		// If this is a register without fields, return the basic unsigned type...
		if (fields == null || fields.isEmpty())
			return unsignedTypeForBits(reg.getSize());

		// Fields, insert bit fields at their exact bit offsets...
		CategoryPath path = new CategoryPath("/" + periph.getName());
		StructureDataType struct = new StructureDataType(path, reg.getName() + "_t", reg.getSize() / 8);
		struct.setPackingEnabled(true);
		fields.sort(Comparator.comparingInt(SvdField::getBitOffset));
		int fieldNumber = 0;
		int lastBitPos = 0;
		for (SvdField field : fields) {
			// Check if we need to add some padding...
			int padding = field.getBitOffset() - lastBitPos;
			if (padding > 0)
				try {
					struct.insertBitField(fieldNumber++, reg.getSize(), lastBitPos, unsignedTypeForBits(reg.getSize()),
							padding, "", "");
				} catch (InvalidDataTypeException e) {
					// TODO Auto-generated catch block
					e.printStackTrace();
				} catch (IndexOutOfBoundsException e) {
					// TODO Auto-generated catch block
					e.printStackTrace();
				}

			// Skip fields that exceed the register size...
			lastBitPos = field.getBitOffset() + field.getBitWidth();
			if (lastBitPos > reg.getSize()) {
				// TODO: Handle this?
				continue;
			}

			// Create the corresponding field...
			try {
				struct.insertBitField(fieldNumber++, reg.getSize(), field.getBitOffset(),
						unsignedTypeForBits(reg.getSize()), field.getBitWidth(), field.getName(),
						field.getDescription());
			} catch (InvalidDataTypeException e) {
				// TODO Auto-generated catch block
				e.printStackTrace();
			}
		}

		// Pad any trailing reserved bits to ensure the struct matches the full register width...
		int trailingPadding = reg.getSize() - lastBitPos;
		if (trailingPadding > 0)
			try {
				struct.insertBitField(fieldNumber++, reg.getSize(), lastBitPos, unsignedTypeForBits(reg.getSize()),
						trailingPadding, "", "");
			} catch (InvalidDataTypeException e) {
				// TODO Auto-generated catch block
				e.printStackTrace();
			} catch (IndexOutOfBoundsException e) {
				// TODO Auto-generated catch block
				e.printStackTrace();
			}

		return struct;
	}

	private static DataType unsignedTypeForBits(int bits) {
		// Use fixed size types, C types like int or long change size with the program data organization...
		if (bits <= 8)
			return new ByteDataType();
		if (bits <= 16)
			return new WordDataType();
		if (bits <= 32)
			return new DWordDataType();
		return new QWordDataType();
	}

	private static String getPeriphBlockDataTypeName(SvdPeripheral periph, SvdAddressBlock block) {
		String name = periph.getName();
		String blockUsage = block.getUsage();
		if (blockUsage != null && !blockUsage.isEmpty()) {
			name += "_" + blockUsage;
		}
		return name + "_t";
	}

	private void commitPeripheralBlockDataType(StructureDataType dataType) {
		// Add struct to the data type manager...
		ProgramBasedDataTypeManager dataTypeManager = mProgram.getDataTypeManager();
		int transactionId = mProgram.startTransaction("SVD " + dataType.getName() + " data type creation");
		boolean ok = false;
		try {
			dataTypeManager.addDataType(dataType, DataTypeConflictHandler.REPLACE_HANDLER);
			ok = true;
		} catch (IllegalArgumentException e) {
			e.printStackTrace();
		}
		mProgram.endTransaction(transactionId, ok);
	}

	private void createListingBlockData(StructureDataType dataType, SvdPeripheral periph, SvdAddressBlock block) {
		// Calculate address of the block...
		Long addrValue = periph.getBaseAddr() + block.getOffset();
		Address addr = mAddrSpace.getAddress(addrValue.longValue());

		// Add data type to listing...
		Listing listing = mProgram.getListing();
		int transactionId = mProgram.startTransaction("SVD " + dataType.getName() + " data type listing placement");
		boolean ok = false;
		try {
			listing.createData(addr, dataType);
			ok = true;
		} catch (CodeUnitInsertionException e) {
			// TODO Auto-generated catch block
			e.printStackTrace();
		}
		mProgram.endTransaction(transactionId, ok);
	}
}
