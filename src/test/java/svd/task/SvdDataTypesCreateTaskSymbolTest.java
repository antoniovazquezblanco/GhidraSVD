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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.util.DefaultLanguageService;
import io.svdparser.SvdDevice;
import io.svdparser.SvdPeripheral;

/**
 * Tests that createPeripheralSymbol puts the labels of a peripheral in a program.
 */
class SvdDataTypesCreateTaskSymbolTest {
	private static SvdDevice device;

	private ProgramDB program;
	private Namespace namespace;
	private SvdDataTypesCreateTask task;

	@BeforeAll
	static void setUpClass() throws Exception {
		// Programs need an initialized Ghidra application...
		if (!Application.isInitialized())
			Application.initializeApplication(new GhidraApplicationLayout(), new ApplicationConfiguration());
		device = SvdDevice.fromFile(new File("src/test/resources/peripheral_symbols.svd"));
	}

	@BeforeEach
	void setUp() throws Exception {
		Language language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("ARM:LE:32:Cortex"));
		program = new ProgramDB("test", language, language.getDefaultCompilerSpec(), this);

		// The task puts all peripheral symbols in this namespace...
		int transactionId = program.startTransaction("Create namespace");
		try {
			namespace = program.getSymbolTable().createNameSpace(null, "Peripherals", SourceType.IMPORTED);
		} finally {
			program.endTransaction(transactionId, true);
		}
		task = new SvdDataTypesCreateTask(program, device);
	}

	@AfterEach
	void tearDown() {
		program.release(this);
	}

	@Test
	void testNoAddressBlocksLabelsBaseAddress() {
		task.createPeripheralSymbol(namespace, peripheral("NOBLOCK"));
		assertEquals(List.of("NOBLOCK@0x40001000"), namespaceSymbols());
	}

	@Test
	void testSingleAddressBlockLabelsBlockStart() {
		// Block offset is 0x4, nothing must be left at the peripheral base address...
		task.createPeripheralSymbol(namespace, peripheral("ONEBLOCK"));
		assertEquals(List.of("ONEBLOCK@0x40002004"), namespaceSymbols());
	}

	@Test
	void testMultipleAddressBlocksGetOneLabelEach() {
		task.createPeripheralSymbol(namespace, peripheral("MULTIBLOCK"));
		assertEquals(List.of("MULTIBLOCK_buffer@0x40004100", "MULTIBLOCK_registers@0x40004000"), namespaceSymbols());
	}

	@Test
	void testSymbolsAreImportedAndInNamespace() {
		task.createPeripheralSymbol(namespace, peripheral("ONEBLOCK"));
		SymbolIterator symbols = program.getSymbolTable().getSymbols(namespace);
		Symbol symbol = symbols.next();
		assertEquals("Peripherals", symbol.getParentNamespace().getName());
		assertEquals(SourceType.IMPORTED, symbol.getSource());
	}

	@Test
	void testAllPeripheralsTogether() {
		for (SvdPeripheral periph : device.getPeripherals())
			task.createPeripheralSymbol(namespace, periph);
		assertEquals(List.of("MULTIBLOCK_buffer@0x40004100", "MULTIBLOCK_registers@0x40004000", "NOBLOCK@0x40001000",
				"ONEBLOCK@0x40002004", "SAMEUSAGE_registers@0x40005000", "SAMEUSAGE_registers_1@0x40005200",
				"ZEROBLOCK@0x40003000"), namespaceSymbols());
	}

	private static SvdPeripheral peripheral(String name) {
		for (SvdPeripheral periph : device.getPeripherals())
			if (name.equals(periph.getName()))
				return periph;
		throw new AssertionError("Peripheral " + name + " is missing from the test SVD file");
	}

	/**
	 * Every symbol in the peripherals namespace as "name@0xADDRESS", sorted.
	 */
	private List<String> namespaceSymbols() {
		List<String> symbols = new ArrayList<>();
		for (SymbolIterator it = program.getSymbolTable().getSymbols(namespace); it.hasNext();) {
			Symbol symbol = it.next();
			symbols.add(String.format("%s@0x%X", symbol.getName(), symbol.getAddress().getOffset()));
		}
		Collections.sort(symbols);
		return symbols;
	}
}
