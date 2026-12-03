using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Xunit;

namespace ArtifactSigning.Gateway.Tests;

public sealed class GatewayWorkerNotifierTests
{
    [Fact]
    public void ClientRequestsOnlyWorkerGrantedWriteRights()
    {
        const PipeAccessRights expected =
            PipeAccessRights.WriteData
            | PipeAccessRights.ReadAttributes
            | PipeAccessRights.WriteAttributes
            | PipeAccessRights.WriteExtendedAttributes
            | PipeAccessRights.ReadPermissions
            | PipeAccessRights.Synchronize;

        Assert.Equal(
            expected,
            GatewayWorkerNotifier.ClientAccessRights);
        Assert.False(
            GatewayWorkerNotifier.ClientAccessRights.HasFlag(
                PipeAccessRights.CreateNewInstance));
        Assert.False(
            GatewayWorkerNotifier.ClientAccessRights.HasFlag(
                PipeAccessRights.ReadData));
        Assert.False(
            GatewayWorkerNotifier.ClientAccessRights.HasFlag(
                PipeAccessRights.ReadExtendedAttributes));
        Assert.True(
            GatewayWorkerNotifier.ClientAccessRights.HasFlag(
                PipeAccessRights.ReadAttributes));
    }

    [Fact]
    public async Task ExplicitClientRightsConnectWithoutPipeCreationRight()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        SecurityIdentifier currentSid =
            WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException(
                "The current Windows identity has no SID.");
        const PipeAccessRights probedRights =
            GatewayWorkerNotifier.ClientAccessRights
            | PipeAccessRights.ReadExtendedAttributes;
        PipeSecurity creationSecurity = CreateProtectedSecurity(
            currentSid,
            PipeAccessRights.FullControl);
        using NamedPipeServerStream server =
            NamedPipeServerStreamAcl.Create(
                GatewayWorkerNotifier.PipeName,
                PipeDirection.In,
                maxNumberOfServerInstances: 1,
                PipeTransmissionMode.Message,
                PipeOptions.Asynchronous
                    | PipeOptions.WriteThrough
                    | PipeOptions.FirstPipeInstance,
                inBufferSize:
                    GatewayWorkerNotifier.RequestIdMessageBytes + 1,
                outBufferSize: 0,
                creationSecurity,
                HandleInheritability.None,
                PipeAccessRights.ChangePermissions);

        using CancellationTokenSource timeout = new(
            TimeSpan.FromSeconds(10));

        // Positive control on the same PipeDirection.In server: prove the
        // pipe direction permits ReadExtendedAttributes when the DACL grants it.
        server.SetAccessControl(CreateProtectedSecurity(
            currentSid,
            probedRights));
        using (NamedPipeClientStream controlClient = new(
                   ".",
                   GatewayWorkerNotifier.PipeName,
                   probedRights,
                   PipeOptions.Asynchronous,
                   TokenImpersonationLevel.Anonymous,
                   HandleInheritability.None))
        {
            Task controlAccept =
                server.WaitForConnectionAsync(timeout.Token);
            await controlClient.ConnectAsync(timeout.Token);
            await controlAccept.ConfigureAwait(true);
        }

        server.Disconnect();

        // Narrow the DACL on the same PipeDirection.In server to only the
        // notifier's rights (omitting ReadExtendedAttributes) and verify the
        // identical client request is now refused by the DACL.
        server.SetAccessControl(CreateProtectedSecurity(
            currentSid,
            GatewayWorkerNotifier.ClientAccessRights));
        using (NamedPipeClientStream deniedClient = new(
                   ".",
                   GatewayWorkerNotifier.PipeName,
                   probedRights,
                   PipeOptions.Asynchronous,
                   TokenImpersonationLevel.Anonymous,
                   HandleInheritability.None))
        {
            Exception? refusal = await Record.ExceptionAsync(
                () => deniedClient.ConnectAsync(timeout.Token));
            Assert.True(
                refusal is UnauthorizedAccessException,
                $"A client requesting ReadExtendedAttributes was not refused "
                    + $"({refusal?.GetType().Name ?? "connected"}); DACL "
                    + server.GetAccessControl()
                        .GetSecurityDescriptorSddlForm(
                            AccessControlSections.Access
                                | AccessControlSections.Owner));
        }

        Guid requestId = Guid.NewGuid();
        GatewayWorkerNotifier notifier = new();
        Task<GatewayWorkerNotificationResult> notification =
            notifier.NotifyAsync(requestId, timeout.Token).AsTask();
        await server.WaitForConnectionAsync(timeout.Token);
        byte[] message =
            new byte[GatewayWorkerNotifier.RequestIdMessageBytes + 1];
        int count = await server.ReadAsync(
            message,
            timeout.Token);
        GatewayWorkerNotificationResult result =
            await notification.ConfigureAwait(true);

        Assert.True(result.IsSuccess);
        Assert.Equal(
            GatewayWorkerNotifier.RequestIdMessageBytes,
            count);
        Assert.True(server.IsMessageComplete);
        Assert.Equal(
            requestId.ToString("D"),
            Encoding.ASCII.GetString(message, 0, count));
    }

    private static PipeSecurity CreateProtectedSecurity(
        SecurityIdentifier identity,
        PipeAccessRights rights)
    {
        PipeSecurity security = new();
        security.SetAccessRuleProtection(
            isProtected: true,
            preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(
            identity,
            rights,
            AccessControlType.Allow));
        return security;
    }
}
