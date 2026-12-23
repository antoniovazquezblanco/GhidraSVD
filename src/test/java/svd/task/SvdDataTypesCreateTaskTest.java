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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.model.data.BitFieldDataType;
import ghidra.program.model.data.DataOrganization;
import ghidra.program.model.data.DataOrganizationImpl;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.StandAloneDataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.Union;
import io.svdparser.SvdAddressBlock;
import io.svdparser.SvdDevice;
import io.svdparser.SvdField;
import io.svdparser.SvdPeripheral;
import io.svdparser.SvdRegister;

class SvdDataTypesCreateTaskTest {
	private static SvdDevice device;

	@BeforeAll
	static void setUp() throws Exception {
		// Data type managers need an initialized Ghidra application...
		if (!Application.isInitialized())
			Application.initializeApplication(new GhidraApplicationLayout(), new ApplicationConfiguration());
		device = SvdDevice.fromFile(new File("src/test/resources/register_sizes.svd"));
	}

	@Test
	void testRegisterSizesWithDefaultDataOrganization() {
		assertRegisterSizes(DataOrganizationImpl.getDefaultOrganization(null));
	}

	@Test
	void testRegisterSizesWith64BitLong() {
		// LP64 targets such as AArch64...
		DataOrganizationImpl dataOrg = DataOrganizationImpl.getDefaultOrganization(null);
		dataOrg.setLongSize(8);
		assertRegisterSizes(dataOrg);
	}

	@Test
	void testRegisterSizesWith16BitInt() {
		// 16 bit targets such as MSP430 or AVR...
		DataOrganizationImpl dataOrg = DataOrganizationImpl.getDefaultOrganization(null);
		dataOrg.setIntegerSize(2);
		assertRegisterSizes(dataOrg);
	}

	@Test
	void testRegistersSharingBytes() throws Exception {
		SvdDevice sharedDevice = SvdDevice.fromFile(new File("src/test/resources/shared_registers.svd"));
		SvdPeripheral periph = sharedDevice.getPeripherals().get(0);
		SvdAddressBlock block = periph.getAddressBlocks().get(0);

		// Commit the data type as it happens when importing into a program...
		StandAloneDataTypeManager dtm = new StandAloneDataTypeManager("test");
		int transactionId = dtm.startTransaction("Commit SVD data types");
		try {
			Structure struct = (Structure) dtm.addDataType(
					SvdDataTypesCreateTask.createPeripheralBlockDataType(periph, block),
					DataTypeConflictHandler.REPLACE_HANDLER);
			assertEquals(0x20, struct.getLength());

			// Registers with the same layout are a single component...
			DataTypeComponent thr = struct.getComponentAt(0x00);
			assertEquals("THR", thr.getFieldName());
			assertEquals(4, thr.getLength());
			assertFalse(thr.getDataType() instanceof Union);
			assertTrue(thr.getComment().contains("RBR"));

			// ...a narrower alias is a member of a union, kept at its offset...
			Union podly = assertUnion(struct, 0x04, 4, "PODLY", "DLY2", "DLY1");
			assertEquals(2, podly.getComponent(1).getLength());
			Structure dly1 = (Structure) podly.getComponent(2).getDataType();
			assertEquals("DLY1", dly1.getComponentAt(2).getFieldName());
			assertEquals(2, dly1.getComponentAt(2).getLength());

			// ...as are registers with different fields...
			Union mode = assertUnion(struct, 0x08, 4, "MODE_IN", "MODE_OUT");
			assertNotNull(findComponent((Structure) mode.getComponent(0).getDataType(), "FILTER"));
			assertNotNull(findComponent((Structure) mode.getComponent(1).getDataType(), "COMPARE"));

			// ...and registers that only share some bytes.
			assertUnion(struct, 0x10, 6, "LOW", "HIGH");

			// The rest of the registers are not affected...
			assertEquals("TAIL", struct.getComponentAt(0x18).getFieldName());
			assertFalse(struct.getComponentAt(0x18).getDataType() instanceof Union);
			// ...and a register that does not fit in the block is dropped.
			assertNull(findComponent(struct, "PAST_END"));
		} finally {
			dtm.endTransaction(transactionId, false);
			dtm.close();
		}
	}

	@Test
	void testRegistersAreRelativeToAddressBlock() throws Exception {
		SvdDevice blockDevice = SvdDevice.fromFile(new File("src/test/resources/block_offset.svd"));
		SvdPeripheral periph = blockDevice.getPeripherals().get(0);
		SvdAddressBlock block = periph.getAddressBlocks().get(0);

		// The block is placed at base address + 0x4, so the structure starts there and
		// register offsets, which are relative to the peripheral base, must have the
		// block offset subtracted...
		Structure struct = SvdDataTypesCreateTask.createPeripheralBlockDataType(periph, block);
		assertEquals(0x10, struct.getLength());
		assertEquals("REG_FIRST", struct.getComponentAt(0x0).getFieldName());
		// ...this includes registers that share bytes and are placed as a union...
		Union shared = assertUnion(struct, 0x4, 4, "SHAREDW", "ALIAS_HI");
		Structure aliasHi = (Structure) shared.getComponent(1).getDataType();
		assertEquals("ALIAS_HI", aliasHi.getComponentAt(2).getFieldName());
		assertEquals("REG_B", struct.getComponentAt(0x8).getFieldName());
		// ...and a register ending exactly at the end of the block still fits.
		assertEquals("REG_LAST", struct.getComponentAt(0xC).getFieldName());
		assertEquals(4, struct.getComponentAt(0xC).getLength());
		// Registers outside of the block are not part of it.
		assertNull(findComponent(struct, "REG_BEFORE"));
		assertNull(findComponent(struct, "REG_AFTER"));
	}

	private static Union assertUnion(Structure struct, int offset, int length, String... members) {
		DataTypeComponent component = struct.getComponentAt(offset);
		assertEquals(offset, component.getOffset());
		assertEquals(members[0], component.getFieldName());
		assertEquals(length, component.getLength());
		Union union = (Union) component.getDataType();
		assertEquals(length, union.getLength());
		assertEquals(members.length, union.getNumComponents());
		for (int i = 0; i < members.length; i++)
			assertEquals(members[i], union.getComponent(i).getFieldName());
		return union;
	}

	/**
	 * Commit the peripheral data types to a data type manager using the given data
	 * organization, as it happens when importing into a program, and check that
	 * every register and field keeps the size declared in the SVD file.
	 */
	private static void assertRegisterSizes(DataOrganization dataOrg) {
		StandAloneDataTypeManager dtm = new StandAloneDataTypeManager("test", dataOrg);
		int transactionId = dtm.startTransaction("Commit SVD data types");
		try {
			for (SvdPeripheral periph : device.getPeripherals())
				for (SvdAddressBlock block : periph.getAddressBlocks()) {
					Structure struct = (Structure) dtm.addDataType(
							SvdDataTypesCreateTask.createPeripheralBlockDataType(periph, block),
							DataTypeConflictHandler.REPLACE_HANDLER);
					for (SvdRegister reg : periph.getRegisters())
						assertRegisterSize(struct, reg);
				}
		} finally {
			dtm.endTransaction(transactionId, false);
			dtm.close();
		}
	}

	private static void assertRegisterSize(Structure struct, SvdRegister reg) {
		DataTypeComponent component = struct.getComponentAt(reg.getOffset());
		assertNotNull(component, reg.getName() + " is missing");
		assertEquals(reg.getSize() / 8, component.getLength(), reg.getName() + " component length");
		assertEquals(reg.getSize() / 8, component.getDataType().getLength(),
				reg.getName() + " data type " + component.getDataType().getName() + " length");

		if (reg.getFields() == null || reg.getFields().isEmpty())
			return;
		Structure fields = (Structure) component.getDataType();
		for (SvdField field : reg.getFields()) {
			DataTypeComponent fieldComponent = findComponent(fields, field.getName());
			assertNotNull(fieldComponent, reg.getName() + "." + field.getName() + " is missing");
			BitFieldDataType bitField = (BitFieldDataType) fieldComponent.getDataType();
			assertEquals(field.getBitWidth(), bitField.getBitSize(),
					reg.getName() + "." + field.getName() + " bit width");
		}
	}

	private static DataTypeComponent findComponent(Structure struct, String name) {
		for (DataTypeComponent component : struct.getDefinedComponents())
			if (name.equals(component.getFieldName()))
				return component;
		return null;
	}
}
