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

import java.io.File;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.svdparser.SvdDevice;
import io.svdparser.SvdPeripheral;

/**
 * Tests for the labels of a peripheral. They go at the start of each address
 * block, which is the base address plus the block offset, and are only suffixed
 * with the block usage when there is more than one block to tell them apart.
 */
class SvdPeripheralLabelsTest {
	private static SvdDevice device;

	@BeforeAll
	static void setUp() throws Exception {
		device = SvdDevice.fromFile(new File("src/test/resources/peripheral_symbols.svd"));
	}

	@Test
	void testNoAddressBlocksLabelsBaseAddress() {
		assertEquals(Map.of("NOBLOCK", 0x40001000L), labels("NOBLOCK"));
	}

	@Test
	void testSingleAddressBlockLabelsBlockStart() {
		// Block offset is 0x4, nothing must be labelled at the peripheral base address...
		assertEquals(Map.of("ONEBLOCK", 0x40002004L), labels("ONEBLOCK"));
	}

	@Test
	void testSingleAddressBlockAtBaseAddress() {
		assertEquals(Map.of("ZEROBLOCK", 0x40003000L), labels("ZEROBLOCK"));
	}

	@Test
	void testMultipleAddressBlocksGetOneLabelEachWithUsageSuffix() {
		Map<String, Long> expected = new LinkedHashMap<>();
		expected.put("MULTIBLOCK_registers", 0x40004000L);
		expected.put("MULTIBLOCK_buffer", 0x40004100L);
		assertEquals(expected, labels("MULTIBLOCK"));
	}

	@Test
	void testBlocksWithTheSameUsageGetUniqueLabels() {
		Map<String, Long> expected = new LinkedHashMap<>();
		expected.put("SAMEUSAGE_registers", 0x40005000L);
		expected.put("SAMEUSAGE_registers_1", 0x40005200L);
		assertEquals(expected, labels("SAMEUSAGE"));
	}

	private static Map<String, Long> labels(String peripheralName) {
		for (SvdPeripheral periph : device.getPeripherals())
			if (peripheralName.equals(periph.getName()))
				return SvdDataTypesCreateTask.getPeripheralLabels(periph);
		throw new AssertionError("Peripheral " + peripheralName + " is missing from the test SVD file");
	}
}
