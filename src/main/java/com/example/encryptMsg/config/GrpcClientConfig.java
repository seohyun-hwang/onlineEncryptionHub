package com.example.encryptMsg.config;

import com.example.encryptMsg.grpc.BotClassifierGrpc;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class GrpcClientConfig {

    private ManagedChannel channel;

    @Bean
    public BotClassifierGrpc.BotClassifierBlockingStub botClassifierStub(
            @Value("${GRPC_CLASSIFIER_HOST:localhost}") String host,
            @Value("${GRPC_CLASSIFIER_PORT:50051}") int port) {

        this.channel = ManagedChannelBuilder
                .forAddress(host, port)
                .usePlaintext() // Internal cluster/Docker traffic without TLS
                .build();

        return BotClassifierGrpc.newBlockingStub(this.channel);
    }

    @PreDestroy
    public void shutdown() {
        if (channel != null) {
            channel.shutdown();
        }
    }
}