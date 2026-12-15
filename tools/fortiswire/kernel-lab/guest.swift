import Foundation
import Virtualization

// A volatile RAM disk and a serial port only. No network, disks or shares.
final class Runner: NSObject, VZVirtualMachineDelegate {
    let vm: VZVirtualMachine
    init(_ args: [String]) throws {
        let loader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: args[1]))
        loader.initialRamdiskURL = URL(fileURLWithPath: args[2])
        loader.commandLine = "console=hvc0 panic=-1 rdinit=/init fortiswire_lab=1 fwtest=" + args[3]
        let port = VZVirtioConsoleDeviceSerialPortConfiguration()
        port.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: nil,
                                                           fileHandleForWriting: .standardOutput)
        let config = VZVirtualMachineConfiguration()
        config.cpuCount = 4
        config.memorySize = 1024 * 1024 * 1024
        config.bootLoader = loader
        config.serialPorts = [port]
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        try config.validate()
        vm = VZVirtualMachine(configuration: config)
        super.init()
        vm.delegate = self
    }
    func guestDidStop(_ virtualMachine: VZVirtualMachine) { exit(0) }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        print(error)
        exit(1)
    }
}
guard CommandLine.arguments.count == 4 && VZVirtualMachine.isSupported else { exit(2) }
let runner = try Runner(CommandLine.arguments)
runner.vm.start { result in
    if case .failure(let error) = result { print(error); exit(1) }
}
DispatchQueue.main.asyncAfter(deadline: .now() + 90) { exit(124) }
dispatchMain()
